use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use g16ckt::{
    Groth16VerifyInput,
    circuit::{CircuitBuilder, StreamingResult},
    groth16_verify,
};
use serde::Deserialize;
use std::{env, fs, str::FromStr, time::Instant};

type G1 = [String; 2];
type G2 = [[String; 2]; 2];

#[derive(Deserialize)]
struct Fixture {
    alpha: G1,
    beta: G2,
    gamma: G2,
    delta: G2,
    coefficients: [G1; 6],
    a: G1,
    b: G2,
    c: G1,
    inputs: [String; 5],
}

fn g1(words: G1) -> G1Affine {
    let [x, y] = words.map(|word| Fq::from_str(&word).unwrap());
    if x == Fq::from(0u64) && y == Fq::from(0u64) {
        return G1Affine::identity();
    }
    G1Affine::new(x, y)
}

fn g2(words: G2) -> G2Affine {
    let [x, y] = words.map(|pair| {
        let [c0, c1] = pair.map(|word| Fq::from_str(&word).unwrap());
        Fq2::new(c0, c1)
    });
    G2Affine::new(x, y)
}

fn main() {
    let [fixture_path, key_path]: [String; 2] = env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .expect("expected the SP1 statement and projected key paths");
    let data: Fixture = serde_json::from_slice(&fs::read(fixture_path).unwrap()).unwrap();
    let proof = Proof::<Bn254> {
        a: g1(data.a),
        b: g2(data.b),
        c: g1(data.c),
    };
    let mut vk = VerifyingKey::<Bn254> {
        alpha_g1: g1(data.alpha),
        beta_g2: g2(data.beta),
        gamma_g2: g2(data.gamma),
        delta_g2: g2(data.delta),
        gamma_abc_g1: data.coefficients.into_iter().map(g1).collect(),
    };
    let inputs = data.inputs.map(|word| Fr::from_str(&word).unwrap());
    assert!(Groth16::<Bn254>::verify(&vk, &inputs, &proof).unwrap());
    assert_eq!(inputs[2], Fr::from(0u64), "expected zero SP1 exit code");
    assert_eq!(inputs[4], Fr::from(0u64), "expected zero SP1 nonce");

    // Remove the bases multiplied by the two header fields already pinned to zero.
    vk.gamma_abc_g1.remove(5);
    vk.gamma_abc_g1.remove(3);
    let projected = [inputs[0], inputs[1], inputs[3]];
    assert!(Groth16::<Bn254>::verify(&vk, &projected, &proof).unwrap());
    let mut changed = projected;
    changed[1] += Fr::from(1u64);
    assert!(!Groth16::<Bn254>::verify(&vk, &changed, &proof).unwrap());
    let mut key_bytes = Vec::new();
    vk.serialize_compressed(&mut key_bytes).unwrap();
    fs::write(key_path, key_bytes).unwrap();
    println!(
        "SP1_PROJECTION_VERIFIED original_inputs=5 projected_inputs=3 changed_journal=rejected"
    );

    let start = Instant::now();
    let result: StreamingResult<_, _, bool> = CircuitBuilder::streaming_execute(
        Groth16VerifyInput {
            a: proof.a.into_group(),
            b: proof.b.into_group(),
            c: proof.c.into_group(),
            vk,
            public: projected.to_vec(),
        },
        160_000,
        groth16_verify,
    );
    assert!(result.output_value, "g16 rejected the projected Vault proof");
    println!(
        "VAULT_G16_BOOLEAN_VERIFIED total_gates={} nonfree_gates={} elapsed_ms={}",
        result.gate_count.total_gate_count(),
        result.gate_count.nonfree_gate_count(),
        start.elapsed().as_millis()
    );
}
