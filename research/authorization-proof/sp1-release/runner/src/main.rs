use std::{env, fs};

use sp1_sdk::{Elf, HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};

#[tokio::main]
async fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    assert_eq!(args.len(), 4, "expected ELF, input, public values and mode");
    let mode = args[3].to_str().expect("mode must be UTF-8");
    assert!(matches!(mode, "execute" | "prove"), "unexpected mode");
    let elf = Elf::from(fs::read(&args[0]).expect("read guest ELF"));
    let input = fs::read(&args[1]).expect("read Proof B packet");
    let expected = fs::read(&args[2]).expect("read registered public values");
    assert_eq!(expected.len(), 64);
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

    if mode == "prove" {
        let proof = client
            .prove(&pk, stdin)
            .with_proof_nonce([0; 4])
            .groth16()
            .await
            .expect("generate SP1 Groth16 wrapper");
        assert_eq!(proof.public_values.as_slice(), expected.as_slice());
        client
            .verify(&proof, pk.verifying_key(), None)
            .expect("verify SP1 Groth16 wrapper");
        let encoded = proof.bytes();
        assert_eq!(encoded.len(), 4 + 3 * 32 + 256);
        assert_eq!(&encoded[4..36], &[0; 32], "success exit code");
        assert_eq!(&encoded[36..68], &*sp1_verifier::VK_ROOT_BYTES, "recursion root");
        assert_eq!(&encoded[68..100], &[0; 32], "registered nonce");
        println!(
            "RELEASE_SP1_GROTH16_VERIFIED program_vkey={} proof_bytes={}",
            pk.verifying_key().bytes32(),
            encoded.len()
        );
    }
}
