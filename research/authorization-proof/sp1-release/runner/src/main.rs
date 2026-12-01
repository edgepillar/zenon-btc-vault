use std::{env, fs};

use sp1_sdk::{
    Elf, HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Proof,
    SP1ProofWithPublicValues, SP1Stdin,
};

mod resume;
mod wrap;

const PROGRAM_VKEY: &str = "0x004e38a45e9b0c0f3f007a149dddeb9b4d2c682a47977bc75aa56b2e63013511";
const COMPRESSED_PROOF_LIMIT: u64 = 16 * 1024 * 1024;

#[tokio::main]
async fn main() {
    sp1_sdk::setup_logger();
    let args: Vec<_> = env::args_os().skip(1).collect();
    assert_eq!(args.len(), 4, "expected ELF, input, public values and mode");
    let mode = args[3].to_str().expect("mode must be UTF-8");
    assert!(
        matches!(mode, "execute" | "compress" | "prove" | "shrink" | "wrap" | "resume-groth16"),
        "unexpected mode"
    );
    let expected = fs::read(&args[2]).expect("read registered public values");
    assert_eq!(expected.len(), 64);
    if mode == "resume-groth16" {
        resume::run(&expected);
        return;
    }
    let elf = Elf::from(fs::read(&args[0]).expect("read guest ELF"));
    if mode == "shrink" || mode == "wrap" {
        wrap::run(elf, &expected, mode == "shrink").await;
        return;
    }
    let input = fs::read(&args[1]).expect("read Proof B packet");
    let mut stdin = SP1Stdin::new();
    stdin.write_vec(input.clone());

    let client = ProverClient::builder().cpu().build().await;
    let (public, report) = client
        .execute(elf.clone(), stdin.clone())
        .await
        .expect("execute registered Proof B verifier");
    assert_eq!(report.exit_code, 0, "registered guest did not exit successfully");
    assert_eq!(public.as_slice(), expected.as_slice());
    println!(
        "RELEASE_SP1_EXECUTED cycles={} public_bytes={}",
        report.total_instruction_count(),
        public.as_slice().len()
    );

    // Negate the commitment opening without changing its X coordinate.
    // Execution must reject the decoded proof at the independent equation.
    let mut changed = input;
    changed[32 + 560 + 164] ^= 0x40;
    let mut rejected = SP1Stdin::new();
    rejected.write_vec(changed);
    // SP1 separates executor errors from guest failure. A rejected
    // input must exit unsuccessfully and leave the journal empty.
    let (rejected_public, rejected_report) = client
        .execute(elf.clone(), rejected)
        .await
        .expect("execute the changed commitment opening");
    assert_ne!(rejected_report.exit_code, 0, "guest accepted the changed opening");
    assert!(rejected_public.as_slice().is_empty(), "guest committed after rejection");
    println!(
        "RELEASE_SP1_REFUSED changed_commitment_opening exit_code={}",
        rejected_report.exit_code
    );

    let pk = client.setup(elf).await.expect("derive the SP1 program verifying key");
    println!(
        "RELEASE_SP1_STATEMENT program_vkey={} journal_fr={} exit_code=0 recursion_root=0x{} proof_nonce=0",
        pk.verifying_key().bytes32(),
        public.hash_bn254(),
        hex::encode(*sp1_verifier::VK_ROOT_BYTES)
    );

    if mode == "compress" || mode == "prove" {
        assert_eq!(pk.verifying_key().bytes32(), PROGRAM_VKEY);
    }

    if mode == "compress" {
        println!("RELEASE_SP1_COMPRESS_STARTED");
        let proof = client
            .prove(&pk, stdin)
            .with_proof_nonce([0; 4])
            .compressed()
            .await
            .expect("generate the compressed SP1 proof");
        assert!(matches!(&proof.proof, SP1Proof::Compressed(_)));
        assert_eq!(proof.public_values.as_slice(), expected.as_slice());
        client
            .verify(&proof, pk.verifying_key(), None)
            .expect("verify the compressed SP1 proof");
        let bytes = bincode::serialized_size(&proof).expect("measure the compressed proof");
        assert!(bytes > 0 && bytes <= COMPRESSED_PROOF_LIMIT);
        let path = env::var_os("RELEASE_SP1_COMPRESSED").expect("compressed proof path");
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .expect("create the compressed proof file");
        bincode::serialize_into(file, &proof).expect("serialize the verified compressed proof");
        println!("RELEASE_SP1_COMPRESSED_VERIFIED proof_bytes={bytes}");
        return;
    }

    if mode == "prove" {
        let proof = client
            .prove(&pk, stdin)
            .with_proof_nonce([0; 4])
            .groth16()
            .await
            .expect("generate SP1 Groth16 wrapper");
        client
            .verify(&proof, pk.verifying_key(), None)
            .expect("verify SP1 Groth16 wrapper");
        write_outer_proof(&proof, &expected);
    }
}

fn write_outer_proof(proof: &SP1ProofWithPublicValues, expected: &[u8]) {
    assert_eq!(proof.public_values.as_slice(), expected);
    assert!(matches!(&proof.proof, SP1Proof::Groth16(_)));
    let encoded = proof.bytes();
    assert_eq!(encoded.len(), 4 + 3 * 32 + 256);
    assert_eq!(&encoded[4..36], &[0; 32], "success exit code");
    assert_eq!(&encoded[36..68], &*sp1_verifier::VK_ROOT_BYTES, "recursion root");
    assert_eq!(&encoded[68..100], &[0; 32], "registered nonce");
    sp1_verifier::Groth16Verifier::verify(
        &encoded,
        expected,
        PROGRAM_VKEY,
        *sp1_verifier::GROTH16_VK_BYTES,
    )
    .expect("verify the serialized SP1 Groth16 wrapper");
    let path = env::var_os("RELEASE_SP1_GROTH16_PROOF").expect("outer proof path");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .expect("create the outer proof file");
    std::io::Write::write_all(&mut file, &encoded).expect("write the verified outer proof");
    println!(
        "RELEASE_SP1_GROTH16_VERIFIED program_vkey={PROGRAM_VKEY} proof_bytes={}",
        encoded.len()
    );
}
