use std::{borrow::Borrow, env, fs::File, io::Read, path::PathBuf, time::Instant};

use bincode::Options;
use slop_algebra::{AbstractField, PrimeField, PrimeField32};
use slop_bn254::Bn254Fr;
use sp1_hypercube::{koalabears_to_bn254, SP1PcsProofOuter, SP1WrapProof};
use sp1_primitives::{SP1Field, SP1OuterGlobalContext};
use sp1_recursion_circuit::{
    machine::SP1ShapedWitnessValues,
    utils::{koalabear_bytes_to_bn254, koalabears_proof_nonce_to_bn254, words_to_bytes},
    witness::{OuterWitness, Witnessable},
};
use sp1_recursion_executor::RecursionPublicValues;
use sp1_recursion_gnark_ffi::Groth16Bn254Prover;
use sp1_sdk::{SP1Proof, SP1ProofWithPublicValues, SP1PublicValues, SP1_CIRCUIT_VERSION};

use crate::{write_outer_proof, COMPRESSED_PROOF_LIMIT, PROGRAM_VKEY};

pub fn run(expected: &[u8]) {
    let input = env::var_os("RELEASE_SP1_SHRUNK").expect("shrink-wrap proof path");
    let mut bytes = Vec::new();
    File::open(input)
        .expect("open shrink-wrap proof")
        .take(COMPRESSED_PROOF_LIMIT + 1)
        .read_to_end(&mut bytes)
        .expect("read shrink-wrap proof");
    assert!((1..=COMPRESSED_PROOF_LIMIT).contains(&(bytes.len() as u64)));
    let wrapped: SP1WrapProof<SP1OuterGlobalContext, SP1PcsProofOuter> =
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(COMPRESSED_PROOF_LIMIT)
            .reject_trailing_bytes()
            .deserialize(&bytes)
            .expect("decode the exact shrink-wrap proof");
    drop(bytes);

    // Use the public-input encoding of the pinned SP1 Groth16 worker.
    let values: &RecursionPublicValues<SP1Field> =
        wrapped.proof.public_values.as_slice().borrow();
    let journal_bytes: [SP1Field; 32] = words_to_bytes(&values.committed_value_digest)
        .try_into()
        .expect("32 journal digest bytes");
    assert!(journal_bytes.iter().all(|byte| byte.as_canonical_u32() < 256));
    let journal = koalabear_bytes_to_bn254(&journal_bytes);
    let program = koalabears_to_bn254(&values.sp1_vk_digest);
    let root = koalabears_to_bn254(&values.vk_root);
    let nonce = koalabears_proof_nonce_to_bn254(&values.proof_nonce);
    let public_values = SP1PublicValues::from(expected);
    assert_eq!(journal.as_canonical_biguint(), public_values.hash_bn254(), "registered journal");
    assert_eq!(format!("0x{:064x}", program.as_canonical_biguint()), PROGRAM_VKEY, "registered program");
    assert_eq!(format!("{:064x}", root.as_canonical_biguint()), hex::encode(*sp1_verifier::VK_ROOT_BYTES), "recursion root");
    assert_eq!(values.exit_code.as_canonical_u32(), 0, "successful guest exit");
    assert_eq!(nonce, Bn254Fr::zero(), "registered nonce");

    let mut witness = OuterWitness::default();
    SP1ShapedWitnessValues {
        vks_and_proofs: vec![(wrapped.vk, wrapped.proof)],
        is_complete: true,
    }
    .write(&mut witness);
    witness.write_vkey_hash(program);
    witness.write_committed_values_digest(journal);
    witness.write_exit_code(Bn254Fr::zero());
    witness.write_vk_root(root);
    witness.write_proof_nonce(nonce);

    let circuit = PathBuf::from(
        env::var_os("SP1_GROTH16_CIRCUIT_PATH").expect("pinned Groth16 circuit directory"),
    )
    .join(SP1_CIRCUIT_VERSION);
    println!("RELEASE_SP1_GROTH16_RESUME_START");
    let start = Instant::now();
    let proof = Groth16Bn254Prover::new().prove(witness, &circuit);
    println!("RELEASE_SP1_GROTH16_RESUME_DONE elapsed_ms={}", start.elapsed().as_millis());
    write_outer_proof(
        &SP1ProofWithPublicValues {
            proof: SP1Proof::Groth16(proof),
            public_values,
            sp1_version: SP1_CIRCUIT_VERSION.to_owned(),
            tee_proof: None,
        },
        expected,
    );
}
