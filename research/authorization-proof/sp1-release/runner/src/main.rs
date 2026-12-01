use std::{env, fs, path::Path};

use sp1_sdk::{Elf, HashableKey, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};

#[tokio::main]
async fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    assert_eq!(args.len(), 4, "expected ELF, input, public values and mode");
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
    assert!(client.execute(elf.clone(), rejected).await.is_err());
    println!("RELEASE_SP1_REFUSED changed_commitment_opening");

    if Path::new(&args[3]) == Path::new("prove") {
        let pk = client.setup(elf).await.expect("set up SP1 wrapper");
        let proof = client
            .prove(&pk, stdin)
            .groth16()
            .await
            .expect("generate SP1 Groth16 wrapper");
        assert_eq!(proof.public_values.as_slice(), expected.as_slice());
        client
            .verify(&proof, pk.verifying_key(), None)
            .expect("verify SP1 Groth16 wrapper");
        println!(
            "RELEASE_SP1_GROTH16_VERIFIED program_vkey={} proof_bytes={}",
            pk.verifying_key().bytes32(),
            proof.bytes().len()
        );
    } else {
        assert_eq!(args[3], "execute");
    }
}
