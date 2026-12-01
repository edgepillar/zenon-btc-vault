use std::{
    env,
    fs::{File, OpenOptions},
    io::Read,
    time::Instant,
};

use bincode::Options;
use sp1_prover::worker::{
    cpu_worker_builder, LocalWorkerClient, ProofId, RawTaskRequest, RequesterId,
    SP1LocalNodeBuilder, TaskContext, WorkerClient,
};
use sp1_prover_types::{ArtifactClient, InMemoryArtifactClient, TaskStatus, TaskType};
use sp1_sdk::{
    Elf, HashableKey, LightProver, Prover, ProvingKey, SP1Proof, SP1ProofWithPublicValues,
    SP1_CIRCUIT_VERSION,
};

use crate::{write_outer_proof, COMPRESSED_PROOF_LIMIT, PROGRAM_VKEY};

pub async fn run(elf: Elf, expected: &[u8], shrink_only: bool) {
    let input = env::var_os("RELEASE_SP1_COMPRESSED").expect("compressed proof path");
    let mut bytes = Vec::new();
    File::open(input)
        .expect("open compressed proof")
        .take(COMPRESSED_PROOF_LIMIT + 1)
        .read_to_end(&mut bytes)
        .expect("read compressed proof");
    assert!((1..=COMPRESSED_PROOF_LIMIT).contains(&(bytes.len() as u64)));
    let bundle: SP1ProofWithPublicValues = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(COMPRESSED_PROOF_LIMIT)
        .reject_trailing_bytes()
        .deserialize(&bytes)
        .expect("decode the exact compressed proof envelope");
    drop(bytes);
    assert!(matches!(&bundle.proof, SP1Proof::Compressed(_)));
    assert!(bundle.tee_proof.is_none(), "unexpected TEE envelope");
    assert_eq!(bundle.public_values.as_slice(), expected);

    // The SDK checks the compressed proof, pinned circuit version,
    // successful exit and the digest of the exact release journal.
    let verifier = LightProver::new().await;
    let key = verifier.setup(elf).await.expect("derive the guest key");
    assert_eq!(key.verifying_key().bytes32(), PROGRAM_VKEY);
    verifier
        .verify(&bundle, key.verifying_key(), None)
        .expect("verify the archived compressed proof");
    drop(key);
    drop(verifier);
    println!("RELEASE_SP1_COMPRESSED_ARCHIVE_VERIFIED public_bytes={}", expected.len());

    // Use the pinned SDK's local shrink and Groth16 workers. Sharing
    // the in-memory client lets the second worker read the first output.
    println!("RELEASE_SP1_WRAP_WORKER_START");
    let artifacts = InMemoryArtifactClient::new();
    let (worker, channels) = LocalWorkerClient::init();
    let node = SP1LocalNodeBuilder {
        worker_builder: cpu_worker_builder()
            .with_artifact_client(artifacts.clone())
            .with_worker_client(worker.clone()),
        channels,
    }
    .build()
    .await
    .expect("start the local wrap worker");
    println!("RELEASE_SP1_SHRINK_WRAP_START");
    let start = Instant::now();
    let wrapped = node.shrink_wrap(&bundle.proof).await.expect("shrink and wrap Proof B");
    println!("RELEASE_SP1_SHRINK_WRAP_DONE elapsed_ms={}", start.elapsed().as_millis());
    if shrink_only {
        // The verified recursion proof is independent of the later Gnark
        // process and can be reloaded in a separate bounded service.
        let size = bincode::serialized_size(&wrapped).expect("measure the shrink-wrap proof");
        assert!((1..=COMPRESSED_PROOF_LIMIT).contains(&size), "the shrink-wrap proof exceeds its archive limit");
        let path = env::var_os("RELEASE_SP1_SHRUNK").expect("shrink-wrap proof path");
        let mut output = OpenOptions::new().write(true).create_new(true).open(path)
            .expect("create the shrink-wrap proof file");
        bincode::serialize_into(&mut output, &wrapped).expect("serialize the shrink-wrap proof");
        output.sync_all().expect("sync the shrink-wrap proof");
        println!("RELEASE_SP1_SHRINK_PROOF_VERIFIED proof_bytes={size}");
        return;
    }
    let input = artifacts.create_artifact().expect("allocate wrapped proof artifact");
    let output = artifacts.create_artifact().expect("allocate outer proof artifact");
    artifacts.upload(&input, wrapped).await.expect("queue the wrapped proof");
    let proof_id = ProofId::new("vault-release-groth16");
    let request = RawTaskRequest {
        inputs: vec![input],
        outputs: vec![output.clone()],
        context: TaskContext {
            proof_id: proof_id.clone(),
            parent_id: None,
            parent_context: None,
            requester_id: RequesterId::new("vault-release-sp1-runner"),
        },
    };
    println!("RELEASE_SP1_GROTH16_WRAP_START");
    let start = Instant::now();
    let task = worker.submit_task(TaskType::Groth16Wrap, request).await.expect("start Groth16");
    let subscriber = worker.subscriber(proof_id).await.expect("subscribe to Groth16").per_task();
    assert_eq!(subscriber.wait_task(task).await.expect("wait for Groth16"), TaskStatus::Succeeded);
    println!("RELEASE_SP1_GROTH16_WRAP_DONE elapsed_ms={}", start.elapsed().as_millis());
    let outer = artifacts.download(&output).await.expect("read the Groth16 proof");
    let proof = SP1ProofWithPublicValues {
        proof: SP1Proof::Groth16(outer),
        public_values: bundle.public_values,
        sp1_version: SP1_CIRCUIT_VERSION.to_owned(),
        tee_proof: None,
    };
    write_outer_proof(&proof, expected);
}
