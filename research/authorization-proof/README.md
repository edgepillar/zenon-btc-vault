# Groth16 authorization statement for the Zeno vault fixture

This experiment proves the successful authorization call in the recorded
[Zeno execution replay](../zeno-execution-replay/README.md). The verifier selects
its expected statement by re-executing the digest-pinned devnet capture and
matching its Settlement batch entries. The probe checks the pre-state witnesses
for an empty authorization slot and a purchased, unused 96-byte quota.

The BN254 circuit takes the fixed-width Bitcoin target as a witness and computes
three values with SHA3-256. It reconstructs the regtest target commitment with
the existing authorization encoding, the canonical zero-deposit `CallL2`
input hash for the `authorize` selector, and the hash of the canonical state
diff. The two sorted writes store the target commitment in slot `01` and update
the quota from 96 purchased and zero used to 96 purchased and 96 used. The
circuit enforces the fixture's authorized caller, contract, domain, Bitcoin
genesis and P2WPKH output format.

Its public statement is a SHA3-256 digest of the
`zenon-btc-vault/groth16-authorization\x00\x01` tag, the capture context
digest, contract ID, caller address, source send hash, target commitment,
input hash and state-diff hash in that order. The capture context digest is
SHA-256 over the concatenated 32-byte authorization and execution capture
digests. The verifier computes the expected public digest from the selected
execution record and the existing Bitcoin target binding.

The [pinned gnark release](https://github.com/Consensys-Incorporated/gnark/releases/tag/v0.16.5)
supplies the Keccak-f permutation and the Groth16 prover and verifier. Fixed
SHA3 padding and bitwise absorption keep the circuit in ordinary R1CS. The
tool requires zero additional proof commitments. The hosted experiment uses
an ephemeral circuit-specific setup and the public synthetic capture. The
retained bundle holds the verifying key and proof.

## Recorded run

The [hosted proof run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/45850625634)
at `f11b33217abf1a28da5964bd721fe38cbcb8845d` used Linux amd64, Go 1.26.8
and gnark 0.16.5. It selected the successful call from devnet batch 5 and
proved the authorization statement with 663,415 constraints and zero
additional commitments. The compressed gnark proof is 164 bytes and the
compressed verifying key is 1,356 bytes. The proof stage took about 114
seconds and peaked at 1.58 GiB of resident memory. This measurement includes
compilation of the circuit, setup, proving and both positive and negative
verification controls.

The circuit refused modified caller and recipient witnesses. The existing
proof failed verification after a change to the selected capture context or
state-diff hash. The [retained proof bundle](proof.json) matches its
[SHA-256 selection](proof.sha256). Subsequent pushes verify the retained
proof under the expected statement from a fresh execution replay of the
same captured inputs.

## Proof boundary

The circuit covers the authorization rule and its two writes. The external
replay establishes the selected checkpoint, input context, pre-state reads,
contract identity and batch commitments. The Zeno Phase 2 outline calls for
a full STF guest, an L1-authenticated input chain and Settlement verification
under the domain registry key. Those requirements and independently verified
mainnet finality remain open. [Phase 2 outline](https://github.com/Zeno-L2/zeno-docs/blob/d74ba1fc4b01583af0daf33a2dedfc84ea2b9419/phase-2/SPEC.md)

## Sprint B release proof

The release command evaluates the fixed-recipient vault at a later eligible
checkpoint. The circuit binds four SHA3-256 sparse Merkle paths. They authenticate
the Settlement batch entry, the contract module hash, the immutable slot and
the Bitcoin authorization slot. Two distinct signatures under a fixed 2-of-3
test roster attest the network, height, checkpoint hash and state root. The
Settlement leaf uses domain 1 and batch 4 on chain 69. The circuit enforces the
entry version, recorded release status, 30-momentum delay and checkpoint height.
The earlier execution proof is qualified through the existing Settlement
path. The new release witness is the checkpoint, signatures and state paths
needed to establish its later eligibility under the fixed test policy.

The public instance is the SHA3-256 digest of the following concatenation.

```text
"zenon-btc-vault/release-proof\x00\x01"
chain:u64be || domain:u32be || source_genesis:bytes32
settlement_storage_prefix:bytes22 || batch:u64be
contract:bytes32 || module:bytes32 || roster_digest:bytes32
canonical_bitcoin_target || signed_transaction_sha256:bytes32
```

The 100-byte P2WPKH and 112-byte P2TR target layouts have distinct script
lengths and witness programs. The Bitcoin regtest runner selects the target
and hashes the exact signed bytes. Bitcoin transaction and spend policy
checks run in Bitcoin Core. The witness supplies the eligible checkpoint
after registration. The circuit maps the digest to two unsigned 128-bit
big-endian public field inputs.

### Settlement path measurement

The benchmark read the archived eligible Batch 4 entry at Momentum 149.
Its 704-byte value and compressed membership proof expand to a 256-level
route with 13 explicit siblings. The input archive SHA-256 is
`4625b9db6284f24bb92ec1b2cab1c85c06acdc21d4928cd01014583b683513bb`.
The authenticated Settlement root is
`9552ae06dee5d8fe9915a83c71822949b870f27f1fa0130624b7a0ee700c44a4`.

| BN254 Groth16 circuit | Constraints | Proving key | Compile | Setup | Prove |
| --- | ---: | ---: | ---: | ---: | ---: |
| Leaf | 587,356 | 126,662,371 bytes | 4.455 s | 94.920 s | 3.597 s |
| One reusable segment of 16 levels | 1,513,317 | 308,958,949 bytes | 12.053 s | 232.677 s | 7.274–7.715 s |

One leaf proof and 16 segment proofs covered the full route. All proofs
were 164 bytes each and the checks against altered public nodes failed
verification. The run took 467.63 s and used 3,668,184 KiB peak RSS with
setup and verification included. The direct 256-level compilation hit a
12 GiB cgroup memory limit. That attempt produced no full circuit, key or
proof measurements. Both jobs selected source `6d3278e` and used gnark
v0.16.5 at `6c651a19662077489e8ac7a4b356d05a45a2ca46` on Linux amd64 with
Go 1.26.8.
[Segmented benchmark](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46259926221/job/141337053339) ·
[Direct attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46259926221/job/141337053521)

### Release certificate and qualification

The release prover uses BLS12-377 Groth16 for all 64 path segments. A
BW6-761 circuit verifies the segment proofs, checks the path direction bits
and joins the endpoints under one digest. The outer BN254 circuit verifies
that aggregate and reconstructs its path keys, leaf hashes and roots from
the release statement. It uses a circuit-specific ephemeral setup that
fixes the inner verifying key and test roster. A consuming verifier must
select the expected release instance and key from trusted context.

The hosted `release-prototype` mode tests the archived 999,000-satoshi
P2WPKH receipt and a Taproot registration prepared against Bitcoin Core
32.1. The Taproot case uses a synthetic Zeno checkpoint derived from the
archived tree with the new authorization value. The fixture signs that
checkpoint with public test keys. Qualification has no native Zenon
consensus claim. Bitcoin Core validates the signed payout and sponsor in
an unsubmitted regtest block. The regtest chain tip stays at the funding block.

The `release-proof` command has these entry points.

```text
release-proof benchmark direct|segments <acceptance.json>
release-proof prove <archived-fixture-dir> <bundle> [<taproot-registration-dir> [<key-output>]]
release-proof select-taproot <archived-fixture-dir> <target-hex> <signed-sha256>
release-proof select-accepted <audited-input> <input-sha256>
release-proof prove-accepted <audited-input> <input-sha256> <bundle> <key-output>
release-proof prepare-registered <new-setup-directory>
release-proof select-registration <contract-id> <target-hex> <signed-sha256>
release-proof prove-registered <setup-directory> <setup-sha256> <audited-input> <input-sha256> <instance> <bundle>
release-proof verify <bundle> <bundle-sha256> <verifying-key-sha256> <instance>
```

The bundle contains the public instance and the compressed gnark proof and
key. The verifier pins the bundle and key before decoding. Setup parameters,
Bitcoin wallet data and signed transaction bytes stay outside the bundle.
A deployment would need independently verified source authority, an approved
setup and verifier-key policy, and interoperability tests with the selected
Praxis or BABE release path.
[Vault architecture decisions](../../docs/architecture-decisions.md)

### Hosted release measurements

The `dce24f61c047ab59699ccb537c5db061cae50675` run built the tool on
Linux amd64 with Go 1.26.8 and measured the release process through an
in-process bundle check. A separate process then verified the saved bundle.
Proving time is the sum of 64 segment proofs, the BW6-761 aggregate proof
and the final BN254 proof. Setup time covers all three circuits. Total time
also includes compilation, controls, key size checks and verification.
The jobs used identical circuit dimensions on separate hosted workers and
generated their own trusted setup parameters. The workflow now allows 120
minutes for the release process to account for the observed timing range.

| Fixture | Total | Setup | Proving | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Archived Settlement checkpoint and P2WPKH receipt | 4,002.14 s | 3,252.37 s | 666.85 s | 12.48 GiB |
| Synthetic checkpoint and P2TR registration | 5,102.45 s | 4,145.72 s | 850.86 s | 12.31 GiB |

The release segment, aggregation and outer circuits used 1,513,317,
1,953,628 and 8,625,768 constraints respectively. The outer proving key
was 2,164,962,385 bytes. The 196-byte compressed proof carries one gnark
commitment and uses a 560-byte compressed verifying key. A compatibility
test for the Praxis or BABE verifier has to cover the commitment checks
and the exact encoded public instance.

Both runs rejected an early checkpoint, ineligible status, altered
checkpoint root, duplicate signer, different Bitcoin target, different
contract and modified signed transaction digest. The job logs and the
following selections identify each retained bundle.

| Fixture | Selection | Value |
| --- | --- | --- |
| Archived | Bundle SHA-256 | `683c31f8aeaf7ac3a13d925a419935892f71e9268169d7caa30482337f60718a` |
| Archived | Verifying key SHA-256 | `ff896d1c87591ff871eb20281f10899014ce20a7a9d5a51030987b84be464a95` |
| Archived | Public instance | `0477c6c99469b694bb145dc01c9761ac6b1e88ed55cc6016de2322008ce69a82` |
| Taproot | Bundle SHA-256 | `82c2a0ba132779d0938d822bbbe969912b2b77778a9841adb8ec85e00ace0a75` |
| Taproot | Verifying key SHA-256 | `c9ec6482c95ff234f54c3cfc1738a4bb52f36cddcd77ca2afa5ef3218276e1ed` |
| Taproot | Public instance | `40da463b5eac91a2f99b1181c946ead1803ff29b575a52e721df68292ef732aa` |

[Archived proof job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46261677403/job/141342565318) ·
[Archived proof bundle](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46261677403/artifacts/15312224947) ·
[Taproot proof job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46261677403/job/141342565630) ·
[Taproot proof bundle](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46261677403/artifacts/15313650852) ·
[Regression checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46261767079)

### Taproot payout gated by the release proof

The `release-regtest` mode fixes the instance from the funded Bitcoin
registration before starting the proof run. It mines one Bitcoin block
and checks that a missing certificate refuses the release. The final
setup writes the verifying key separately before producing the outer
proof. The release verifier uses the key digest from that file, the
registered instance and the selected bundle digest.

The verifier checks changed target, signed byte digest and key controls
before verifying the positive proof. It then opens the same regtest
chain, checks block membership, the unspent vault and CSV cutoff, and
confirms the exact registered transaction with a relayer's P2A child.
The receipt binds the input registration, proof and Bitcoin confirmation.
The signed transaction stays in the runner's private registration. The
source checkpoint uses the synthetic Sprint B policy.
[Regtest release verifier](../../vault_evidence/release_proof_regtest.py)

The hosted run at `e21a05b673a08f127dafaebc48bbc3b28e072ad9` confirmed the
registered 1,000,000-satoshi payout with one confirmation at regtest height
107. Registration selected the instance at height 106. The payout gate
refused a missing proof, a different target, a different signed transaction
digest and a different verifying key. Bitcoin Core confirmed the same signed
bytes that the registration selected. The BN254 proof process took 3,607.13
seconds and peaked at 13,095,704 KiB RSS, including circuit compilation,
setup and verification controls.
[Proof and Bitcoin confirmation job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46270093565/job/141368838712)

| Retained selection | SHA-256 |
| --- | --- |
| Signed transaction bytes | `c7ab0edd564499164dbdbfe79bb6ccd989307b178ac238deacace267d9ef1127` |
| BN254 verifying key | `8ee85310cf749df05f2f111af673478bd83b55a091cc04be6e01a6ba93d8b4f0` |
| Proof bundle | `c624767faba8e19e09293c9dddb74834011f2a683e6a04a704986ef82585bed6` |
| Release receipt | `8a94a345d199a147648fdd4d4b21e3c169dee541e342e77d978a4a264f18d30b` |

[Proof bundle](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46270093565/artifacts/15316035599) ·
[Regtest release receipt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46270093565/artifacts/15314959753)

### Accepted Settlement replay

The `release-accepted-input` mode selects one completed devnet and regtest
workflow attempt by run ID and source SHA. It verifies the original archive
digests and their manifests, reconstructs the accepted execution journal,
verifies Proof A against the pinned Groth16 key, and checks the eligible
Settlement entry and the recorded Bitcoin authorization. Its input retains
the actual eligibility membership path and the matching contract paths.
`release-accepted` also produces and verifies a BN254 proof for that input.

The signed checkpoint profile replays 31 Momentum signatures and checks
both nodes' three Settlement paths at the cut. The archived P2WPKH run
`46115346873` retains header summaries and both observed frontiers.
Replay checks their linkage and attributes the live checkpoint
observations to the original jobs. The archive audit verified the eligible
Batch 4 path at Momentum 159, the observed cut at Momentum 189 and the
recorded 999,000-satoshi payout.
[Archived source run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46115346873) ·
[Accepted witness audit](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46279518027/artifacts/15317337575) ·
[Replay inputs and jobs](../../.github/workflows/zeno-checks.yml)

The replay uses the `zenon-btc-vault/accepted-release-replay\x00\x01`
domain. Its instance includes the digest of the chain, genesis, eligible
height, Momentum hash and Settlement root immediately before the Bitcoin
target. The prover checks that changing only the eligible Momentum hash
invalidates the proof under the newly selected instance. The audit
selects this instance after the source run and records the historical
regtest payout. The original registration profile fixes its instance
before the future checkpoint. The replay still uses the public test
roster and ephemeral setup. Native checkpoint replay and Proof A verification
run outside the release circuit.

The accepted replay job at `8c6154d2c05262c860e090f29881140e9ff3a66d`
passed with the archived Momentum 159 witness. Proof generation and
verification by a separate process took 73 minutes and 35 seconds.
The selected instance verified, and the proof was refused under an instance
with a changed Momentum hash. The retained proof archive SHA-256 is
`1848daced352fc983b1d32613ae639a11c0e3995de185f8bbeb1e6c39928a447`.
[Accepted release job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46279518027/job/141398280195) ·
[Accepted release proof](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46279518027/artifacts/15319949445)

The later signed Taproot run `46274692132` accepted the same-run Proof A
in devnet Settlement and confirmed a 1,000,000-satoshi regtest payout.
The independent `release-accepted-input` replay selected attempt one at
`a6045c24b93811b10a860ecf72d0539a1ef0a7d1`. It verified the eligible
Momentum 158 path, replayed 31 signed headers and six state proofs at
the Momentum 188 cut, and matched the recorded payout to the selected
Bitcoin target. The retained witness archive SHA-256 is
`254e57693bfff20d862d5aa01ef04b0ce0f0e43fcb2830b02726fc3a1821a8ac`.
[Signed Taproot source run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46274692132/job/141385650421) ·
[Independent replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46294965546/job/141446749193) ·
[Signed acceptance witness](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46294965546/artifacts/15323831135)

The `release-accepted` job at `3e167468fc05f0f84d8713efe1395eb6df326698`
replayed the signed Taproot source and generated a second 196-byte Proof B
for the Momentum 158 witness and recorded payout. A separate process
verified the bundle under the selected 560-byte verifying key. The proof
process took 5,144.54 seconds and used 13,106,648 KiB peak RSS. The refusal
controls covered a changed Momentum hash and signed transaction digest.
The proof archive SHA-256 is
`1ee230aa71e797af879beae3cf56e2a5d3ea7ddeeab4510a8d4e671e3c702c06`.
[Signed Taproot proof job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46295366891/job/141448013519) ·
[Signed Taproot proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46295366891/artifacts/15326558913)

### Native checkpoint proof before payout

The `proof-gated` end-to-end mode collects the signed native checkpoint
after Settlement accepts Proof A and then stops the isolated devnet. It
checks Proof A and the native checkpoint offline, selects Proof B's
instance from the real eligible path and the registered Bitcoin target,
and checks that the payout entry point refuses a missing Proof B.

A separate process verifies Proof B before the payout. Bitcoin Core
checks the recorded regtest branch, unspent outpoint, refund window and
registered signed transaction when confirming the sponsored payout.
The receipt binds the proof, verifying key, accepted input and signed
checkpoint by SHA-256. The workflow uploads the public evidence files.
This test selects the instance after native eligibility and uses the
test roster and ephemeral setup described above.
[End-to-end workflow](../../.github/workflows/zeno-release-e2e.yml)

### Verifying key and public instance selected before proving

In `release-registered` mode, the prover prepares the three Groth16
setups before downloading the source evidence. The setup manifest pins the
prover executable, three stage constraint counts and exact key bytes.
The verifier selects the outer BN254 key from this setup and derives
the public instance from the contract ID, Bitcoin target and signed
transaction digest.

The prover then loads the audited Settlement path. It reuses the prepared
keys and checks that the accepted inputs reproduce the registered public
instance. A separate process verifies the saved proof against that instance
and the previously selected key. The proving keys stay in runner scratch.

This profile exercises early key and instance selection against a recorded
payout. The `registered-proof-gated` devnet mode establishes that selection
while the proposal is pending. It uploads the registration and verifying key
before resuming the devnet to submit Proof A. The payout verifier later
checks the original registration digest, the eligible input and the proof
under the registered key. The experiment uses the public test roster and a
single-runner setup.
[Registered proof workflow](../../.github/workflows/zeno-checks.yml) ·
[Devnet workflow](../../.github/workflows/zeno-release-e2e.yml)

The archived registered replay at `a34251562bad73b768be5f5b95e31f1b75264313`
prepared all keys and verified its 64 segment proofs. It reached the
48-minute proving deadline while reopening the compressed BW6-761 proving
key. Subsequent runs save the locally generated proving keys uncompressed,
buffer their I/O and retain the size, digest and checked point decoding.
The registered proving deadline is now 90 minutes. The verifying key is
still selected before accessing the source witness.
[Archived registered replay job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46288482097/job/141426444855)

Run `46301014015` at `17a56a65a28408f9f37976f8c2ec017416a8f023`
completed preparation in the new format in 2,992.56 seconds. Peak RSS
was 12,877,556 KiB. The BLS12-377, BW6-761 and BN254 proving keys were
920,837,477, 1,702,465,631 and 4,305,052,657 bytes. The registered
verifier archive was uploaded before the archived Settlement witness
was accessed. These measurements cover preparation and key writing.
[Uncompressed setup job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46301014015/job/141465703381) ·
[Registered verifier archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46301014015/artifacts/15327970372)

The same attempt then reused those keys against the archived Momentum 159
Settlement path and produced a 196-byte Proof B. Its proof process took
1,852.00 seconds at 11,615,656 KiB peak RSS. A separate process verified
the saved proof under the registered instance and selected 560-byte
verifying key. The proof controls refused an ineligible checkpoint and
a duplicate checkpoint signer. They also refused changes to the root,
contract, Bitcoin target and signed transaction digest. The proof archive
SHA-256 is
`d0fd7dfac6760ca1182a89627724d254ce690e8b38f48b9d07cd69a7871ee615`.
[Registered archived Proof B](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46301014015/artifacts/15328464908)

Run `46290258346` at `cf1e47e94df34e6fe4b8133074523ab1408d116d`
completed the registered key setup and uploaded its registration before
entering the wait for the same-run Proof A. The archived registration,
setup manifest and verifying key are bound by archive SHA-256
`1df47d0324617f23f6a88c90611021089928cf6d8bd163fe0c10f67052b4f7f1`.
[Registration job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290258346/job/141434612883) ·
[Registered instance and key archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290258346/artifacts/15325295211)

The same attempt then compressed and verified its Core proof. The
compressed archive is bound by SHA-256
`19918ed6c9cb44178bdfd6cc2412abf73cdcfa0377dce65df6362fcfcf9ca90b`.
This is the input to the outer proof stage in the same workflow.
[Compression job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290258346/job/141459123666) ·
[Compressed proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290258346/artifacts/15328208620)

The outer job verified the same journal's BN254 outer proof in 1,709.42
seconds at 14,782,444 KiB peak RSS. Artifact `15329770998` is bound to
the same attempt at SHA-256
`6e956b2cfe55279a60fef847e4c4f640f1c0e809079dcf29fc398ebd112c5649`.
The registered devnet job waits for the Groth16 proof derived from this
artifact before submitting the batch to native Settlement.
[Outer proof job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290258346/job/141486478294) ·
[Outer proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290258346/artifacts/15329770998)

GitHub reported that the Groth16 runner lost communication during proving.
The devnet job exited at its proof wait, before Settlement submission,
Proof B generation, and Bitcoin payout. The
`registered-proof-gated-46290258346` recovery profile binds the exact
original journal and checks the retained proposal, outer proof, and wrapper
archives. Its result applies to the interrupted journal as archived Proof A
evidence.
[Interrupted Groth16 job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290258346/job/141494960428) ·
[Devnet wait result](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290258346/job/141434612883)

Recovery attempt 1 at `aa06ce40054252df00bff9d555e828926567f6f5` produced
the 256-byte Proof A for journal
`ad254ca1d359167273f00a13db60efb0d35cfdf615cfe92d9c14dd012d0c6d78`.
It took 656.83 seconds and peaked at 15,488,064 KiB RSS. The independent
verifier accepted the saved proof under the original key and journal.
The fixture SHA-256 is
`c49cc8a18092a667323aba19c58390884a9def36c62a730aee64a687e0c12a16`.
Artifact `15332013531` is 1,422 bytes with archive SHA-256
`be3192e952c7e94dc27e4ea9e6fadef2ba3a6734d428e3908ff0cb0be14977ce`.
[Recovery job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46315126844/job/141510182775) ·
[Proof A archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46315126844/artifacts/15332013531)

Run `46344930870` at `eda1a3aed78f387a4d007e7ce67e5490bc2dc655`
replayed the same archive and journal with `GOMEMLIMIT=13GiB`. It
produced a 256-byte proof and passed the independent verifier. Proving
and verification took 644.87 seconds at 15,499,212 KiB peak RSS. The two
hosted replays reported similar peak memory under the tested settings.
[Go memory target replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46344930870/job/141604914768) ·
[Verified archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46344930870/artifacts/15344028437)

The live workflow allows one Groth16 retry after GitHub reports a runner
communication failure. The retry reads the same attempt's pinned outer
proof and wrapper. The live devnet accepts an artifact only after its
corresponding job succeeds and the artifact matches the original run and
source revision. Submission still checks the Groth16 proof against the
registered journal.

The offline release replay records the original run conclusion and the
Groth16 producer. It can select the same-attempt retry archive when GitHub
records a communication loss for the primary job and the release job
completes the native checkpoint and payout receipt gates. The replay
checks the source metadata, archive digests and the proof for the journal
committed by the accepted Settlement entry.

Attempt 1 of `46315613831` stopped during devnet configuration. The
configured domain had accepted `setApprovedDAModes`. The subsequent
`setAssetConfig` send was published and its receive was unobserved at the
300-second deadline. The Core job exited at the proposal gate. The capture
runner now reports the producer and RPC frontiers before shutdown when
configuration fails.
[Devnet configuration job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46315613831/job/141514430853) ·
[Core proposal gate](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46315613831/job/141514430813)

Attempt 1 of `46318402491` at `cfbd74fc84a1afc5572b607832516f75d4c7bc2e`
captured the three ordered calls and selected the regtest target. It
uploaded the 7,647-byte proposal archive with SHA-256
`cdfbdab526a9f7908a1298f0ee4b60ce80dbaf8afcc99a4137f321f280831be7`.
The same-run Core job passed its proposal gate and entered proving.
[Capture job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141523291822) ·
[Proposal archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15334470256) ·
[Core job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141523291940)

The same devnet job completed the Proof B registration step before
Settlement submission. Its 1,887-byte archive includes the public
instance, setup manifest and selected verifying key. The archive
SHA-256 is
`7c7df86fd690f2532ec7daaa903ac3fc5fb3e35eadc98641565c4ed81cbd885d`.
[Pre-Settlement registration](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141523291822) ·
[Public instance and key archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15335352698)

The same attempt generated and verified the Core proof in 4,473.94
seconds at 15,473,256 KiB peak RSS. The Core archive contains
146,349,598 bytes and has SHA-256
`f7aab0a21aa6a4fe779c39f83eb4ea7f84a2b3e26382c5c691bba1e8e3fceb7d`.
The compression job selected this proof from the same attempt.
[Core proof job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141523291940) ·
[Core archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15336524927) ·
[Compression job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141552942400)

That compression step completed in 88 minutes and 6 seconds. It verified
the 290,588-byte compressed proof against the original journal and refused
an altered journal. The proof SHA-256 is
`94aa9cb6dd50eae7eea716a03586aac5cc2b8da236e28f73b31474b1b0dca31e`.
Its 290,730-byte archive, SHA-256
`c5fdcb104de4ac82ddd9a673e5367f9687e89c168a9bcfe0a4a067d6dae032ca`,
became the input for the BN254 outer stage in the same attempt.
[Compressed proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15340851275) ·
[BN254 outer job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141580694440)

The BN254 outer step constructed and verified its proof in 18 minutes
and 44 seconds. Its proof SHA-256 is
`ea44018926176ccb2ffc3b5e68d6ff3a19340efb9036427ead4bad2cdc14a17d`.
The same attempt selected its 353,354-byte archive for final Groth16
proving, with archive SHA-256
`4c004cd2b042c472b8b0d27fa03fc5b7bb12d3ad8a9afe0cc4524ad7e9403ab8`.
[Outer proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15340923330) ·
[Groth16 job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141586707370)

GitHub recorded a communication loss in the primary Groth16 job. The
same-attempt retry used the original outer proof and verified a
256-byte Proof A for journal
`1abed32c977f2cd9b76ea7dcc52a82b37ef0db65734ad98c64f10ee6c3e544da`.
The proving and verification process took 707.91 seconds and peaked at
15,398,448 KiB RSS. The fixture SHA-256 is
`21fa3c02516d039151c7132c338028054ce1720363c07858366c4294ec56a9a3`.
The 1,421-byte archive has SHA-256
`26aac2fee651a54bc2c68091ad43a88e65292a01aa7a0369044824364afce344`.
The devnet job selected the same-attempt retry archive for Settlement.
[Same-attempt Groth16 retry](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141603716348) ·
[Proof A archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15343838808)

Settlement accepted Proof A at Momentum 121 and the entry became eligible
at Momentum 150. The two-node checkpoint cut was at Momentum 180. After
stopping the devnet nodes, the native job replayed 31 Momentum signatures
and six cut-state paths. The registered payout was refused before Proof B
was available. The 6,771-byte Settlement acceptance archive has SHA-256
`8a07351d13aad276fcc07ef067e208f323454497dc159375ca66f337332ed643`.
The 8,710-byte checkpoint archive has SHA-256
`65a06eb6bca05aa4876a44a4b1b075e568ae5ecb1d70ad5f85f1d725c7d0b0eb`.
[Native release job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141523291822) ·
[Settlement acceptance](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15343929900) ·
[Signed checkpoint](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15344602474)

The same native job produced a 196-byte BN254 Proof B over four complete
256-level paths. Proving took 1,584.56 seconds and peaked at 11,387,852
KiB RSS. The job verified the bundle using the key and payout instance
registered before Settlement. The bundle SHA-256 is
`394c8c0c53b5c747402f0144fedf8415fa1c85ade4a9abe6a9688f0d63f72c6d`.
Bitcoin Core confirmed the exact 1,000,000-satoshi sponsored Taproot
payout in regtest block 107. The transaction ID is
`b5d222b19df3015fcb8d87831d7cda8d92f244ee7b751480a6b6ac25921c3168`.
The native job finished successfully. The workflow attempt retains the
failure conclusion from the original Groth16 runner communication loss.
The 4,454-byte Proof B archive has SHA-256
`84892dfbebe866e16496dda987e462091c9db84048347170f6af6d20b40c0a86`.
The 11,228-byte payout receipt archive has SHA-256
`2a55e4f04dd3ee7949cd5c37c45a06c82583bf38997b32a8221287ff4779411f`.
[Proof B archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15345708251) ·
[Bitcoin payout receipt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/artifacts/15346046643)

Run `46350394268` attempt 1 at `7a59b1d36007a415b9e7ec3dde2a996dea318c93`
selected the original archives, including the same-attempt Proof A retry.
It reverified Proof A, replayed the signed checkpoint, reproduced the
accepted input byte for byte and reverified Proof B under the registered
key. It checked the archived Bitcoin receipt against the captured target.
The 4,032-byte replay archive has SHA-256
`bc7bcc49a13466d27ac3e8a85321ddb78f07240549884594ec5827790bdcbb96`.
[Independent archive replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46350394268/job/141622355066) ·
[Replay archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46350394268/artifacts/15346505503)

A separate qualification at `ad576ae8b60f92039eeef33b59727b2e4fe08ba8`
used that archive to encode the first 16 coordinates of a Praxis
ciphertext for a fixture message. It verified the source run, registration
and selected key before building the equations. The 764,139-byte prefix
was bound to the registration record's SHA-256
`d6738a18c89a50ed1d91d8bdd1ebe83d96b2ee333f65e5dac0a6a1d22110f976`
and passed checked group decoding.
[Pre-Settlement ciphertext job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46326445115/job/141546230123) ·
[Group ciphertext design](../../docs/architecture-decisions.md#group-ciphertext-and-public-statement)

### Registered Praxis payout

Build from this directory. The registration directory contains
`native-proof-registration.json`, `setup/setup.json` and
`setup/release-bn254.vk`. Use the SHA-256 of the registration record
selected before Settlement. The payout file contains the binary
transaction bytes whose digest appears in that registration.

```sh
go build -mod=readonly -trimpath -o "$RELEASE_PROOF" ./cmd/release-proof
"$RELEASE_PROOF" praxis-plan "$REGISTRATION_DIR" "$REGISTRATION_SHA256" "$PAYOUT_BYTES"
"$RELEASE_PROOF" praxis-encrypt "$REGISTRATION_DIR" "$REGISTRATION_SHA256" \
  "$SIGNED_PAYOUT_FILE" "$CIPHERTEXT_BYTE_BUDGET" "$CIPHERTEXT_FILE"
"$RELEASE_PROOF" praxis-decrypt "$REGISTRATION_DIR" "$REGISTRATION_SHA256" \
  "$PROOF_B_BUNDLE" "$PROOF_B_SHA256" "$CIPHERTEXT_FILE" "$CIPHERTEXT_SHA256" \
  "$PAYOUT_BYTES" "$BABY_STEPS" "$GIANT_STEPS" "$OPENED_PAYOUT_FILE"
```

The plan reports the compiled statement digest and required ciphertext
bytes. The encryptor checks the signed payout digest and budget before
creating a new private file. A complete result includes the byte count
and SHA-256 after syncing the output. An interruption can leave a partial
ciphertext at the requested path. The experimental profile uses the
isolated regtest registration and the parameters measured above.

The decryptor verifies Proof B under the registered instance and key.
It uses the proof to reconstruct the linked witness and opens the
registered ciphertext with explicit search limits. It checks both the
ciphertext digest and the recovered signed transaction digest before
creating the payout file. Transaction submission is a separate step.

Run `46328420313` attempt 1 at `2788a4ec98017ed2eb1c7c0235f39f4ea240e700`
built the release command and used the archived pre-Settlement record
from run `46318402491`. For 35 payload bytes, the plan reported
1,036,821,135,147 ciphertext bytes and matched the earlier statement
digest. The encryptor refused bytes outside the signed transaction
commitment. The decryptor refused a bundle with the registered key and
a different instance. Both refusals occurred before output creation.
The full-size ciphertext and payout recovery remain open.
[Command qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46328420313/job/141552426532) ·
[Retained Proof B regression](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46327991377)

### BLS12-377 setup for the registered Praxis statement

The wrapped profile records an additional setup digest before Settlement.
Prepare the wrapper from the selected BN254 key after `prepare-registered`
and before the initial native proof registration. The wrapper setup needs
the release verifier key alone. It verifies the original two public
instance scalars and the proof's Pedersen opening.

```sh
RELEASE_KEY_SHA256="$(sha256sum < "$WORK/setup/release-bn254.vk" | cut -d ' ' -f 1)"
"$WORK/release-proof" praxis-prepare-wrapper "$WORK/setup/release-bn254.vk" \
  "$RELEASE_KEY_SHA256" "$WORK/praxis-wrapper"
WRAPPER_SETUP_SHA256="$(sha256sum < "$WORK/praxis-wrapper/setup.json" | cut -d ' ' -f 1)"
python3 -B -m vault_evidence.native_proof_regtest register "$WORK" "$BITCOIND" \
  --praxis-wrapper-setup-sha256 "$WRAPPER_SETUP_SHA256"
```

Keep the registration, original BN254 verifier key and wrapper manifest
with its BLS12-377 verifier key. Planning and encryption use those public
files. Opening uses the exact prepared wrapper proving key and prover
executable to turn a verified BN254 Proof B into the registered BW6-761
witness. The wrapper has the same trusted setup requirement as the
existing release prover. A wrapped registration requires the ciphertext
seal at native submission and payout.

Add `--praxis-compact-wrapper` to the registration command to select
schema 3 and the polynomial BW6-761 verification equations. The
registration digest fixes that selection for `praxis-plan`,
`praxis-encrypt`, `praxis-encrypt-pending`, and `praxis-decrypt`. The
record binds the BN254 Proof B key and the BLS12-377 setup digest. The
compact circuit checks the Groth16 and Pedersen pairing products
independently. It computes the two fully fixed Groth16 terms when
compiling the statement.

Use `--praxis-optimized-wrapper` during registration to select schema 4.
This binds the setup pins and selects the layout with grouped fixed
Miller lines, compressed cyclotomic squares and 103 Module-SIS rows.
Planning, encryption and opening derive the parameters from the pinned
registration. The full payout requires a ciphertext seal before
Settlement. The 35-byte fixture projects to 281,521,190,475 bytes.
[Optimized verifier measurement](../../docs/architecture-decisions.md#grouped-fixed-miller-line-factors)

### Settlement submission with a registered ciphertext

The `praxis-proof-gated` mode of the Zeno release workflow captures the
pending proposal and prepares the selected registration. The release job
downloads the same-attempt Proof A and checks it against the captured
journal with the pinned offline verifier before encoding the ciphertext.
It seals the complete ciphertext and checks the verified proof fixture's
digest again before sending Proof A to native Settlement. The release job
then replays the checkpoint, creates the registered Proof B, decrypts the
ciphertext and confirms the opened Taproot parent in Bitcoin Core regtest.
[Zeno release workflow](../../.github/workflows/zeno-release-e2e.yml)

The Praxis job allows up to 16 hours for the Proof A producer chain,
including the existing recovery for a confirmed hosted runner
communication failure. Any recovered proof must come from the same
attempt and pass the same offline check.

The workflow defaults to registration schema 4. Select
`praxis_registration_schema=5` for the experimental verifier with the
shared G2 trace and fused Miller step. The manual registration command
selects the same statement with `--praxis-fused-wrapper`. The schema,
source verifying key and wrapper setup are bound by the registration
digest and select the equations used for planning, encryption and opening.
[Fused verifier measurements](../../docs/architecture-decisions.md#shared-g2-membership-trace-and-fused-miller-square)

Schema 6 selects the SP1 wrapper and a maximum ciphertext budget of
10 GiB. The registration pins the SP1 verifier and program keys before
sealing. After native Settlement, the job proves the registered Proof B,
compresses and wraps that proof in separate bounded processes, and checks
the 356-byte SP1 proof against the registered journal. The confirmation
step requires both Proof B and the checked SP1 proof before opening the
ciphertext. The receipt records both proof digests and the authenticated
Taproot transaction digest.

Archive replay checks the pre-Settlement seal, native Proof B, SP1 proof
and regtest witness commitment. The release workspace keeps the ciphertext
and signed transaction. The upload includes the seal, public verifier and
proofs. The current layout still has to meet the 100-bit research target.

With schema 6, select `praxis_sp1_hosted=true` to begin on a standard
GitHub-hosted Linux runner and start the release runner once the Proof A
outer proof is ready. The capture job retains the pending Bitcoin state
until the release runner publishes its ephemeral recipient certificate.
The release runner checks the public proposal and cold devnet checkpoint
and opens the sealed regtest handoff with its private key. Both the
ciphertext seal and the native Settlement submission run on the release
runner, followed by Proof B, SP1 opening and regtest confirmation.

Run `46420446258` attempt 1 at `fba8d11f5b45bb3c91de1430b58bb2e16c871575`
derived the schema 5 registration from the retained pre-Settlement
record. The planner reproduced the byte counts for the 35-byte fixture
and the 16,384-byte payload cap under one statement digest. The bounded
test wrote and read 16 coordinates. The header command accepted the
schema 5 stream, and the schema 4 reader refused it with the registration
binding held fixed.
[Registered schema 5 qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46420446258/job/141853943458)

This mode uses a disposable Linux runner labeled `zeno-praxis-isolated`
for the release job. Provision Docker Compose, `gh` and `jq` with a
dedicated runner identity. Supply an owned ciphertext allocation in
`SPV_TASK_SCRATCH` and a separately reviewed devnet fixture workspace in
`ZENO_DEVNET_FIXTURE_ROOT`. npm creates executable links in the fixture
workspace. Each root must be an absolute, canonical directory owned by
the runner with mode `0700`. The roots must be disjoint.
[GitHub self-hosted runner reference](https://docs.github.com/en/actions/reference/runners/self-hosted-runners) ·
[npm executable links](https://docs.npmjs.com/cli/v11/using-npm/config/#bin-links)

The default ciphertext budget for a 16,384-byte payload cap is
281,521,206,824 bytes for schema 4 and 191,473,141,928 bytes for schema 5.
With both roots on one filesystem, allow the ciphertext
budget plus 24 GiB before setup and plus 21 GiB at sealing. On separate
filesystems, allow the ciphertext budget plus 10 GiB for its allocation
and 24 GiB for the devnet workspace before setup. The devnet workspace
still requires 21 GiB free at sealing. The isolated runner retains the
ciphertext, proving keys and opened transaction. The upload lists contain
the public registration, seal, verifier material and release evidence.
The job logs bounded progress counters for ciphertext writes and reads.
The seal and payout receipts record completion and authentication.

In the registered Linux amd64 source run `46318402491`, the setup and
Proof B processes peaked at 12,892,164 KiB and 11,387,852 KiB RSS,
respectively. The isolated runner also needs memory for the operating
system and container services.
[Registered setup and Proof B run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141523291822)

The default opening budget uses 268,435,456 baby steps and 34,359,738,368
total giant-step intervals. The baby-step table has about 2.67 GiB of
backing arrays. The coordinate encoding and opening throughputs still require
complete-run measurements. The seal upload must precede the native
checkpoint gate in the same attempt. The archive replay checks that
ordering, both proof bindings, the signed checkpoint, and the seal and
payout digests. Reopening the ciphertext requires its retained bytes and
the prepared wrapper proving key.

The same phases are available as individual commands for an already
captured proposal.

With the pending native devnet proposal captured and the Proof B key
registered, record the complete ciphertext before submitting Proof A.
Use the isolated Linux runner and a managed ciphertext allocation sized
by `praxis-plan`. The seal binds the ciphertext digest and size, the
original proposal, the registered instance and the signed payout digest.

```sh
python3 -B -m vault_evidence.native_proof_regtest seal-praxis "$WORK" "$BITCOIND" \
  --registration-sha256 "$REGISTRATION_SHA256" --praxis-ciphertext "$CIPHERTEXT_FILE" \
  --praxis-byte-budget "$CIPHERTEXT_BYTE_BUDGET"
SEAL_SHA256="$(sha256sum < "$WORK/native-praxis-seal.json" | cut -d ' ' -f 1)"
bash research/zeno-validity-devnet/run-devnet.sh resume-praxis-checkpoint \
  "$WORK" "$REGISTRATION_SHA256" "$SEAL_SHA256" "$CIPHERTEXT_FILE"
```

The resume step checks the ciphertext header against the pinned
registration and layout before sending Proof A. It hashes the header
and the rest of the file through the same open descriptor. The acceptance
record carries the seal digest from before submission.

The pending encryptor records the size and SHA-256 after writing the
complete stream and before syncing the ciphertext. Use `--praxis-recover-seal`
with `seal-praxis` and the original pending proposal and ciphertext to
recover after the sealing command exits. This mode requires the
native completion record and verifies the registered header, byte count
and full ciphertext digest. It syncs the ciphertext and directory, then
creates the seal or reuses an existing byte-identical seal. Preserve any
output left without a valid completion record for inspection.

The workflow gives the native encryptor 16 hours within the 17-hour
sealing command. A native timeout stops the encryptor and waits for it to
exit. If it recorded completion, the sealing command verifies and syncs
the existing ciphertext. If the outer 17-hour deadline is reached, the
workflow records that attempt's timeout and gives the recovery command
up to 45 minutes in the same attempt. Settlement remains gated on the
verified seal.

After the native checkpoint replay, pass both pins to `prepare`. Use
the existing `prove-registered` command to write
`accepted-release-proof.json` for that intent. The workflow retains the
verified Proof B bundle and its intent before opening starts. The
payout receipt binds the same proof digest. Confirm with the same pins
and the encrypted file.

```sh
python3 -B -m vault_evidence.native_proof_regtest prepare "$WORK" "$BITCOIND" \
  --registration-sha256 "$REGISTRATION_SHA256" --praxis-seal-sha256 "$SEAL_SHA256"
python3 -B -m vault_evidence.native_proof_regtest confirm "$WORK" "$BITCOIND" \
  --registration-sha256 "$REGISTRATION_SHA256" --praxis-seal-sha256 "$SEAL_SHA256" \
  --praxis-ciphertext "$CIPHERTEXT_FILE" --praxis-opened-payout "$OPENED_PAYOUT_FILE" \
  --praxis-baby-steps "$BABY_STEPS" --praxis-giant-steps "$GIANT_STEPS"
```

Confirmation verifies the selected proof and checks the live regtest
checkpoint, vault output and refund window before opening. The release
checks the Bitcoin state again before it submits the payout. Opening
checks the full stream's SHA-256 before the signed search. The Taproot
parent comes from the opened bytes. The confirmed receipt binds the seal,
ciphertext and transaction digests. The staged Bitcoin Core control uses
a synthetic opening to check this transaction boundary. Qualification of
the full ciphertext route requires a same-run native Settlement proof
and complete decryption.

The Praxis receipt also binds the confirmed `wtxid` to the signed-byte
SHA-256 and the BIP141 witness commitment to the recorded regtest block
header. That block pays its coinbase reward to the fixed `raw(51)` script.
Archive replay reconstructs the coinbase and the transaction Merkle root
from the recorded header, reward and transaction identifiers. The funding
header and its coinbase transaction ID prove inclusion of the registered
vault transaction ID in the isolated two-transaction funding block. Replay
checks the linked regtest headers and their proof of work from that block
through the pre-proof Bitcoin checkpoint to the payout block. The raw
funding and payout transactions remain in the isolated workspace.
[BIP141 witness commitments](https://bips.dev/141/#commitment-structure) ·
[Bitcoin Core transaction Merkle roots](https://github.com/bitcoin/bitcoin/blob/v32.1/src/consensus/merkle.cpp) ·
[Bitcoin Core regtest parameters](https://github.com/bitcoin/bitcoin/blob/v32.1/src/kernel/chainparams.cpp)

Run `46330057127` attempt 1 at `28212eecdb5c7f8f2aa3180590e1badcd551892f`
passed 50 unit tests and the Bitcoin Core 32.1 control. With the signed
transaction field omitted from the registration passed to the release
runner, the control refused missing and changed opening bytes and
observed the vault output unspent with an empty mempool. It then confirmed
the exact supplied 1,000,000-satoshi regtest payout with a fresh sponsor.
The checkpoint and proof gates in this Bitcoin boundary control use
fixtures. The same revision passed the checks against the public
pre-Settlement registration, including refusal of mismatched transaction
bytes on standard input.
[Bitcoin Core control](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46330057127/job/141557562228) ·
[Registered Praxis check](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46330065802/job/141557593906)

The Bitcoin regtest suite at `9f12c9da525cf45932ea5b67bd8c5c0d8ca40e3a`
passed 53 unit tests and the Bitcoin Core 32.1 regtest integrations on
Linux arm64. The runner loaded the pinned Linux arm64 release archive.
The same source passed the default Linux amd64 regtest job.
[Linux arm64 regtest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46353290642/job/141631484713) ·
[Linux amd64 regtest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46353290024)
