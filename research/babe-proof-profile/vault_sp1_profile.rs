use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use g16ckt::{
    Groth16VerifyInput,
    circuit::{CircuitBuilder, StreamingResult},
    groth16_verify,
};
use serde::Deserialize;
use std::{env, fs, path::Path, str::FromStr, time::Instant};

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

fn write_and_read<T: CanonicalSerialize + CanonicalDeserialize>(path: &Path, item: &T) -> T {
    let mut encoded = Vec::new();
    item.serialize_compressed(&mut encoded).unwrap();
    fs::write(path, encoded).unwrap();
    let bytes = fs::read(path).unwrap();
    let mut input = bytes.as_slice();
    let decoded = T::deserialize_compressed(&mut input).unwrap();
    assert!(input.is_empty(), "unexpected trailing bytes in {path:?}");
    decoded
}

fn main() {
    let mut args = env::args().skip(1);
    let fixture_path = args.next().expect("expected the SP1 statement path");
    let profile_path = args.next().expect("expected the projected profile directory");
    let mode = args.next();
    assert!(
        args.next().is_none() && matches!(mode.as_deref(), None | Some("--serialize-only")),
        "unexpected projection option"
    );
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
    let directory = Path::new(&profile_path);
    fs::create_dir(directory).unwrap();
    let exported_vk = write_and_read(&directory.join("verifying-key.bin"), &vk);
    let exported_proof = write_and_read(&directory.join("proof.bin"), &proof);
    let exported_inputs = write_and_read(&directory.join("public-inputs.bin"), &projected);
    assert_eq!(&exported_vk, &vk);
    assert_eq!(&exported_proof, &proof);
    assert_eq!(&exported_inputs, &projected);
    assert!(Groth16::<Bn254>::verify(&exported_vk, &exported_inputs, &exported_proof).unwrap());
    println!(
        "SP1_PROJECTION_VERIFIED original_inputs=5 projected_inputs=3 changed_journal=rejected"
    );
    if mode.is_some() {
        return;
    }

    let start = Instant::now();
    let result: StreamingResult<_, _, bool> = CircuitBuilder::streaming_execute(
        Groth16VerifyInput {
            a: exported_proof.a.into_group(),
            b: exported_proof.b.into_group(),
            c: exported_proof.c.into_group(),
            vk: exported_vk,
            public: exported_inputs.to_vec(),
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
