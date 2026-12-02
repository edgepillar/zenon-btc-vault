# Live proof-bearing SubmitBatch

This experiment applies the [proposed batch statement](../zeno-validity-statement/README.md)
to three fresh `CallL2` inputs on isolated chain 69. The pinned devnet builds
the PR 12 Settlement overlay with the verified proposal guest key. Four setup
batches deploy the immutable authorizer and buy its storage using the existing
devnet executor. The authorizer runs under the pinned Go WASM runtime.

## From pending inputs to proof

The capture stops the disposable executor after the fourth setup batch. It
queues three calls, waits for their L1 receives and selects a v3 Momentum. At
that checkpoint, the input-sequence cursor is at batch 4 with four consumed
inputs. The new batch is absent, and the three outstanding ordinals point to
the captured sends. The witness builder checks these values against the
Momentum state root and replays all four setup batches from their L1 inputs.
It uses the resulting pre-state and the three confirmed source inputs to
produce the prospective commitment and public journal.

The devnet is rebuilt on a fresh runner from the pinned source and a cold
checkpoint. The checkpoint manifest identifies files from the five nodes'
chain, consensus, rollback cache and state-tree databases. Each unique object
is stored once by its digest. The fresh runner verifies the manifest, restores
only those databases, and checks the same genesis, v3 checkpoint and pending
ordinals before the proof run can begin.

The proof workflow binds the exact witness, guest and journal. It produces a
Core proof, verifies the serialized proof, aggregates it, verifies the BN254
outer proof and generates the 256-byte Groth16 wrapper. The wrapper is verified
with the pinned Ziren v2.0.0 release key. Successful jobs publish individual
outputs so later stages can reuse them by digest.

## Captured checkpoint

The capture job used source revision `02a4833d5c5e5ad77de8352672b5ea56f1f00684`.
It selected Momentum 99 with hash
`225b785c49e5cd3fa8fd15b7aac661491f99b222978c3e7f1af423d5ebd65aed`
and root `53b9b175f1a5d44783791e8c7cf05a501a01832c83b05ea2377e829df6c46bfd`.
The three calls were admitted and batch 4 was absent. The cold checkpoint
contains 80 file references to 40 distinct objects.
[Capture job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46026658716/job/140599679686)

The preflight restored the exact checkpoint on a fresh runner and proved the
same ordinals, batch absence and cursor at the resumed chain. It reached
Momentum 120 with the proposal still pending. The separate proof tool build
reproduced the proposal guest ELF and pinned guest key.
[Restore preflight](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46026658716/job/140611460946) · [Proof tools](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46026102217/job/140597785715)

| Item | Value |
| --- | --- |
| Proposal witness SHA-256 | `a2b3f422f2e8db88acf1807b8b2f5a4d51bcaf811db916a8650e914a90dfff12` |
| Checkpoint TAR SHA-256 | `01e6993848bcce8aa91c584d56671dd75281de5b209775fe25da75f767c7208d` |
| Journal | `42b7c623baa319b2d79e95f38b183bd9a44feb4e25ae8cdcbead3ffc06399f03` |
| Ending input link | `16e9b3992026ad9253a182f01e68a0eef02b5d38cc5af55e600e68b066cb340b` |

## Verified proof stages

The proving run selected controller revision `9d66cb2b376c61d143e8534e0c39c0fcf2e43525`.
It verified the serialized Core proof for the new journal and aggregated all
167 shards. The resulting recursive proof passed read-back verification for
the same journal and guest key.

| Stage | Bytes | SHA-256 | Job |
| --- | ---: | --- | --- |
| Ziren Core | 146,349,466 | `2189de0a3dec19aec6f2d01ff1dfdc2b2024f506e93cd19628a8e082999af85b` | [Core](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46030531390/job/140612973697) |
| Recursive proof | 290,588 | `83a41ad0a140c56a18f2390604d9f003418e61b709ab6cf882293492f0ffcb9a` | [Recursion](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46030531390/job/140642006726) |

The verified BN254 outer proof has SHA-256
`78d2dcb49710d6e825a776d787690d556581d50eac8238d3b5cfb73deb2001af`.
[Outer proof job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46030531390/job/140667915490)

The 256-byte Groth16 proof passed verification against the pinned release key.
Its raw SHA-256 is
`a1e1b629a6d38483e2c11174e28b948507e61973cdb74fc5a21d5f168a1dd30d`.
The fixture JSON SHA-256 is
`6067cb907a1bd3fdd9ff23976f51d80d86886c0c1bb71d35e9f602ed56e1e839`.
[Groth16 job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46030531390/job/140678025767) · [Fixture artifact](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46030531390/artifacts/15223754159)

## Acceptance evidence

The final runner verifies the checkpoint and journal again and submits the
proof once through Settlement's `SubmitBatch` with the configured devnet
executor. The client checks the embedded receive status and reads the batch,
cursor and input-chain anchor under the receive Momentum's state root. The
producer and RPC node must agree on that Momentum. The accepted batch must
match all seven proposed commitment hashes. The cursor must advance to batch
5 with seven consumed inputs. The stored anchor must contain the new cursor
and the ending input link calculated before proving.

The acceptance run used source revision `d7fa4ab2bbf765f24c28baf20625a60eddd87e1b`.
It confirmed the valid proof-bearing send at Momentum 122 with receive code `1`.
The confirmed send payload matched the signed payload byte for byte. It carried
644 bytes and used 64,792 Plasma under the prototype's tariff.
[Acceptance job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46052640002/job/140687469636)

| Checkpoint | Batch 4 | Next batch ID | Consumed inputs | Input-chain anchor |
| --- | --- | ---: | ---: | --- |
| 99, before proving | Absent | 4 | 4 | Absent |
| 120, after restoring | Absent | 4 | 4 | Absent |
| 122, after acceptance | Present | 5 | 7 | Ending link stored |

| Accepted transaction | Value |
| --- | --- |
| Send hash | `0dd1bb08d255f3fc5725dfec507a0ca749bac3df0b8935b56e13c066b1edcfce` |
| Receive hash | `072704a20271978322dc3789fa6a3e6bd1928aa1048dd67085ad8a7e22631d46` |
| Momentum hash | `c42579ddf276aa71c0212d2fc1dc5fbb08f54864e7b91d57a5d04293cb2aa871` |
| Momentum state root | `4a0de4b164f3e8a3947df16b0fd3e0a710004464b7bf68f968338a81b4ab0ab2` |

An independent SHA3-256 reconstruction checked all 13 state proofs, the three
assigned send hashes, the full accepted commitment, cursor, ending anchor and
Groth16 public inputs. The earlier acceptance run reported the hexadecimal
encoding length. The final run reused the same checkpoint and proof and
measured the confirmed payload bytes directly.
[Earlier acceptance](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46052023492/job/140685423675)

The exact [acceptance record](acceptance.json) and [Groth16 fixture](groth16-fixture.json)
are retained with their [acceptance checksum](acceptance.sha256) and
[fixture checksum](groth16-fixture.sha256). The archived acceptance artifact is
bound to run `46052640002`, attempt 1.
[Acceptance artifact](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46052640002/artifacts/15224783871)

The protocol profile retains the Phase 1 setup batches and withdrawal delay.
The result is scoped to the three-call authorizer profile and the devnet
overlay. [Phase 2 outline](https://github.com/Zeno-L2/zeno-docs/blob/d74ba1fc4b01583af0daf33a2dedfc84ea2b9419/phase-2/SPEC.md)

## Validity-backed Bitcoin regtest release

The [release workflow](../../.github/workflows/zeno-release-e2e.yml)
combines the validity proof with the existing fixed-output regtest registration.
Bitcoin Core first funds the vault and validates a signed transaction with a
single 999,000-satoshi payout. The authorization call commits to that
registration's Bitcoin genesis, funding outpoint, recipient script and amount.
The witness builder exports an absence proof for the prior authorization slot
and post-state proofs for the module hash, immutable policy and target slot.
An independent verifier checks those paths before the proof run.

The capture and release job keeps the two local chains on its runner. Dedicated
jobs generate and verify the proofs on fresh runners. They take the qualified
proposal from the current run and pass verified proof files by digest.

After the proof stages, the restored devnet accepts the same commitment through
Settlement. The runner checks the batch entry at its eligible Momentum and
binds the contract proofs to the accepted post-state root. The native release
gate checks the SHA3-256 preimages and Ed25519 signatures of the selected
Momentum and its successors. With that check complete, the release rechecks the
registered spend against the original Bitcoin regtest tip and confirms the exact
bytes. A successful run records the state roots, both chain receipts
and the SHA-256 of the original signed transaction. The regtest data and signed
transaction stay on the runner. The experiment uses a runner-held registration
and the devnet's configured withdrawal delay.

### Running the manual release workflow

Start **Zeno release end to end** from Actions for the revision under test.
Choose `capture` to fund the Taproot vault, verify the pending authorization
against the registered Bitcoin target, and check the resumed devnet. The
proposal artifact includes the exact target and a SHA-256 manifest. The
batch remains pending when this mode finishes.

Set `replay_cold_devnet=true` with `capture` to hand the stopped
native devnet to a second hosted runner. The artifact contains the
five nodes' cold chain databases. The destination rechecks the archive
size and SHA-256 from the producing job, the captured proposal manifest
and each restored database object's digest. It verifies the original
genesis, pending input ordinals, Momentum and state root, then waits
for the restored chain to advance with the batch still pending. The
Bitcoin regtest data and signed transaction stay in the capture
workspace. This check qualifies the native devnet handoff.
Select `cold-devnet-replay` with `cold_devnet_source=run:commit` to
restore the retained artifacts from a completed capture on another
runner.

The native capture retained 80 file references to 36 distinct objects
in a 41,175,040-byte checkpoint. A separate Linux runner restored the
same Momentum 99 and advanced to Momentum 119 with Settlement still
pending. The checkpoint SHA-256 was
`ecd39c2b392bd8b1a9c831123cefee50fce7c72d67336fd57c582129c6cab16a`.
[Native capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46691349110/job/142799326821) ·
[Archived cold replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46696849139/job/142819133883)

Set `replay_sealed_regtest=true` with `capture` to qualify a separate
Bitcoin regtest handoff. The receiving job generates a disposable
private key and publishes its recipient certificate. The capture job
seals the original signed registration, public blocks and its synthetic
relayer backup to that certificate. The receiving job authenticates
the handoff under the same proposal, restores the original block tip
and validates the original Taproot parent with a new sponsor signature.
The receiver validates the package against the original tip with an
empty mempool.
The certificate and encrypted handoff artifacts expire after one day.

Run `46694173502` verified the transfer on separate hosted runners.
The encrypted handoff archive was 54,512 bytes, and the receiver
restored the pending Taproot payout and relayer at Bitcoin regtest
height 106. It validated a newly sponsored package at that same tip.
[Sealed regtest replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46694173502/job/142809455415)

The hosted schema 6 run `46699924687`, attempt 1, at
`069425a148b81d54620c72e4b29429ea7f39db03` captured a fresh pending
batch and retained its proposal and cold checkpoint. A separate job
generated the Core proof in 3,408.04 seconds at 15,218,096 KiB peak
RSS and verified it against the captured journal. Its raw proof
SHA-256 is `5cf42108990b87b38570558b534295c3e9eb909cd570f71ba52856d5e1a8671e`.
Artifact `15525646787` retained the proof in a 146,349,598-byte archive
for the next proof stage. This checkpoint qualifies the fresh capture
and Core proof.
[Fresh capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/142838275321) ·
[Verified Core proof](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/142838275356)

The compression job in the same attempt completed in 4,210.33
seconds at 13,193,120 KiB peak RSS. It verified the compressed proof
and reported raw SHA-256
`e15e666538a9f751214d1df13de055dbbb2eb4c7e74f6f181946a95105855ce3`.
Artifact `15531828978` retains it in a 290,730-byte archive for
30 days. The next job uses that archived proof for the BN254 wrap.
[Compression and verification job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/142897570868)

The BN254 outer stage in the same attempt ran for 2,082.77 seconds
and peaked at 14,879,168 KiB RSS. It verified the outer proof and
retained `outer.bin` in the 353,476-byte artifact `15535069524`.
The archive SHA-256 is
`37b09deaa4c08813ba37de0335caf6c7dca61d403a8845e35353285b34137e97`.
The separate hosted release job started and published the ephemeral
recipient for the regtest handoff. The capture supplied that recipient
with the 54,512-byte archive `15537146347`, with archive SHA-256
`60eb569b6ee53639462fb6dadc5d25f8bd3ed7b873cd8fe9eb15708dc1f05bbe`.
The receiver selected that handoff from the same attempt, restored
the pending Taproot registration and relayer, and restored the
pending cold devnet with its ciphertext workspace reservation.
[BN254 outer proof](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/142946271212) ·
[Hosted release job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/142970315098)

GitHub reported loss of runner communication during the primary
Groth16 job of that attempt. It ended before publishing the fixture,
and GitHub did not return a downloadable job log. The underlying
cause is undetermined. The same-attempt recovery job validated the
failure annotation, downloaded the same outer proof and wrapper
by artifact ID, and prepared the pinned circuit. It generated and
verified a 256-byte Groth16 proof for the same journal in 737.37
seconds at 15,467,744 KiB peak RSS. The fixture SHA-256 is
`2523045760829b3061d15b6efd27c307d8fe9ad723681c2ab7e83631b3594e34`.
Artifact `15541499470` is the 1,422-byte archive at SHA-256
`90d6c61777f1bf964b8a9cb62c3d7192be634c60870fab64b31f0525135bb41d`.
[Primary Groth16 job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/142970315050) ·
[Same-attempt Groth16 recovery](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/143003013816) ·
[Recovered fixture archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/artifacts/15541499470)

The release job in that attempt registered the Proof B instance and
verification key before accepting Settlement. Its 1,987-byte
registration archive `15544860293` has SHA-256
`ae10722f27423450922142df337db9fb6e37cb0aa34aeeaca5a4d9c9e4a3f8c8`.
The job selected the same-attempt recovery archive, verified Proof A
against the pending journal with the native checker, and moved to
sealing at 21:48:49 UTC. The checkpoint gate was still pending at
that transition.
[Registration and pre-seal verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/142970315098) ·
[Registration archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/artifacts/15544860293)

The sealing step finished at 21:59:57 UTC on December 1, 2026. The
same job published the seal and SP1 verifier as archive `15543302969`,
1,111 bytes, with archive SHA-256
`25b693faf7cfecda4973325bfdb11d5296732e980097713762a6a63aa037ab46`.
The archive was created during the successful upload step. The native
checkpoint gate started at 21:59:58 UTC after that upload.
[Seal archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/artifacts/15543302969)

The native checkpoint gate succeeded at 22:12:01 UTC. It retained the
6,840-byte acceptance archive `15544888889` at SHA-256
`c03a84f294112ffc17ecc17b535a06f9f92d60e1c5ac515c740d5a9488f928d5`
and the 8,268-byte checkpoint archive `15545861170` at SHA-256
`fb80bca68eb87c4c8e7b6d27e9c588eb76ffc9269b23eea7d06de5c49718f1b6`.
The offline signed-checkpoint replay and missing-Proof-B refusal both
passed before Proof B generation started.
[Acceptance archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/artifacts/15544888889) ·
[Checkpoint archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/artifacts/15545861170)

The hosted release job generated and verified the native Proof B in
the successful proof step from 22:12:06 to 22:56:22 UTC. The same
attempt uploaded the 4,554-byte archive `15549071287`, with SHA-256
`d3799cc397a8013607fa52e7c836e52899b29dd13829703a98dd89698c42a785`,
before starting the SP1 wrapper.
[Native Proof B archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/artifacts/15549071287)

#### Confirmed original Bitcoin regtest payout

The hosted release job verified the SP1 wrapper at 01:50:30 UTC on
December 2, 2026, and retained it in the 469-byte archive `15561581400`
at SHA-256
`757165876a094368880b9440fe36e0dc6ebcd047b7f98cf4a5dd018c6ebc803d`.
It then opened the complete 4,774,813,015-byte ciphertext. The
confirmation command checked the opened payout against the original
signed transaction commitment, mined the spend and compared the
Bitcoin Core block transaction with the opened bytes. It completed
in 987.18 seconds at 8,555,224 KiB peak RSS. The receipt checkpoint
binding passed at 02:06:58 UTC, and the hosted release job succeeded.
[Verified SP1 archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/artifacts/15561581400) ·
[Confirmed release job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/job/142970315098)

| Field | Recorded value |
| --- | --- |
| Settlement send | `dff2314e83352c1859ed2bb45f942127dc4dae927341e7f8d10d34bb36a43929` |
| Acceptance and eligibility | Momentum 134 and Momentum 163 |
| Registered Proof B bundle SHA-256 | `4f7628ba4c6ff399a073627f735d785cfe9ab07a4a62c55d03ef4701041cc6b2` |
| SP1 Groth16 proof SHA-256 | `e774044363c57f1b2a52d10ecd8f9f1d7cedd801848486ebe5d2f51cffe37593` |
| Ciphertext SHA-256 | `4344fd6a314ca6a9c5d422d43f8ddbdd67c7afcb5156b52c18d2fe52d0b47159` |
| Signed transaction SHA-256 | `996b024332e440ad76b551db6b1a6bffb31e4e907b8dca1d691c73239966f65d` |
| Bitcoin regtest transaction ID | `d9bac3c5a6c0985935b94865fd79cdd28fe4c8ec585cb574878b40c3077a254e` |
| Bitcoin regtest witness transaction ID | `1795fdb28d6251da165bd25ba48bf30a698af85bb8d6ad1578b3c6fa718074d0` |
| Bitcoin regtest block hash | `7143b0f9a6e4fc2d94808b9169d9d9da098259d03e2afbf0533c99310f824d42` |
| Payout | 1,000,000 satoshis in block 107 with one confirmation |

The 11,338-byte release receipt archive `15561912771` has SHA-256
`ead142228964dee75cbd1fd25a09de0bb3f9a0752d4d96eb30ce9ac6e4018069`.
The workflow retained its overall failure status from the primary
Groth16 runner communication failure. The recovery and hosted release
jobs both succeeded in the same attempt.
[Release receipt archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/artifacts/15561912771) ·
[Source workflow attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46699924687/attempts/1)

Independent hosted run `46792657077`, attempt 1, at
`e6053b7d5aa193c01bc2e7ffb817d4ef76584346` replayed the source
archives. It reverified Proof A and Settlement, 31 header signatures,
six cut state paths, the registered Proof B, the SP1 wrapper and the
Bitcoin witness commitment in the recorded block. The replay bound
the ciphertext seal to the same signed transaction digest. The live
source job performed the ciphertext opening and Bitcoin Core
confirmation. The replay retained the 4,626-byte audit archive
`15562502766` at SHA-256
`1208f9861fe87d915ccd60232c7bc205f9becaa118902dcd72ab63121afa4dcf`.
The archive expires on March 2, 2027.
[Independent release replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46792657077/job/143158728723) ·
[Replay audit archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46792657077/artifacts/15562502766)

The hosted schema 6 release caps the ciphertext at 10 GiB. The
release job also checks for 24 GiB of free workspace above the
configured cap before restoring the cold devnet. The ciphertext
and restored workspaces live on the per-job hosted virtual machine.
The upload steps retain the seal metadata, proof and verifier, and
the release receipt under their individual retention settings. The
ciphertext file is excluded from those uploads.
[Hosted release workflow](../../.github/workflows/zeno-release-e2e.yml) ·
[GitHub-hosted runner lifecycle](https://docs.github.com/en/actions/how-tos/manage-runners/github-hosted-runners/use-github-hosted-runners)

The fresh windowed run `46727004272`, attempt 1, at
`198f80f44eb89c38b6e7382375c4ffa242602d5d` captured the three pending
calls, checked the selected Bitcoin target, and verified the
persisted devnet before the Core job began. The proposal archive
`15536090416` is 7,649 bytes with SHA-256
`1674cd4f1384484c396f514764c1399981f24403d3ff3ed4e4da17c11b17c279`.
The cold checkpoint archive `15534623332` is 49,715,549 bytes with
SHA-256 `0fe0b0164a5acae8c10345a027c5abd6c68f701b4632d219d7e468107d07c1d4`.
The Core job selected that proposal, proved it in 3,433.87 seconds
at 15,190,776 KiB peak RSS, and verified the proof for its journal.
The proof SHA-256 is
`a0862765a8769d4b7647e138d26493ca4ea606059dabe38db0fe7d18084ad1b4`.
The same attempt uploaded it as archive `15539596881` with 146,349,598
bytes and archive SHA-256
`71a86b353b57f685d130396097cd98ffa48c7f7efdb39845994f86bed7a6f204`.
The compression job then started on that proof.
[Windowed capture and persistence checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/job/142935282766) ·
[Core proof job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/job/142935282928) ·
[Compression job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/job/142993496725)

The windowed compression job completed in 4,304.32 seconds at
12,952,512 KiB peak RSS. It verified `compressed.bin` at SHA-256
`338049ba0a0ec360438976a264432ac7e9821e55507de5a0ea857526270619f0`.
The 290,730-byte archive `15545873017` has SHA-256
`ec573370e3db023dbe8599cb69b153a6b0e6c3e81ecce864f19ce8d3bcbe76e4`.
The outer prover started on the same attempt.
[Windowed BN254 outer proof job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/job/143040646498)

The outer proof completed in 1,280.09 seconds at 14,816,852 KiB peak
RSS. The raw proof SHA-256 is
`c7196940cc7f97b767373d2adfe8e14fa2966ee9f438ae5ce9e49da5853671b5`.
Its 353,449-byte archive `15547813077` has SHA-256
`8c75543ea5364f9b4dc68f77d586c75bd831e9422e17a25153da7620f6fd41e8`.
The hosted release job and Proof A Groth16 job began on that attempt.
[Windowed hosted release job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/job/143054052866) ·
[Windowed Groth16 job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/job/143054052724)

GitHub reported loss of runner communication in the windowed primary
Groth16 job at 23:31:30 UTC. Its fixture was missing and the job log
was unavailable. The recovery job confirmed the failure annotation
and downloaded the same pinned outer proof and wrapper before
preparing the circuit.
[Windowed same-attempt recovery](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/job/143082753735)

The windowed receiver restored the pending Taproot registration from
encrypted handoff `15547408940`, a 54,512-byte archive with SHA-256
`ccaa9057e19add573b40f6c6c30ef084b193236ac6267a5f086ea44bcee3b335`.
It also restored the cold native devnet and passed the ciphertext
space reservation before starting registration.
[Windowed regtest handoff](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15547408940)

The receiver completed registration at 23:34:42 UTC. It published
the 2,008-byte archive `15552127086` at SHA-256
`baab04b25728f5d1367afc8fba7faf9232b4e238f6450e245b5eb1d1e3725e01`
and waited for the same-attempt Groth16 proof before sealing.
[Windowed registration archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15552127086)

The recovery job generated and verified a 256-byte proof for that
journal in 597.28 seconds at 15,515,036 KiB peak RSS. The fixture
SHA-256 is
`896ae0e0a03fa423830d859053e6e054453b3de5b8c0fa6e5cab6a81dae8c2c0`.
It published the 1,421-byte archive `15552886609` at SHA-256
`496615e176847b3d99fb6bc253a04a0ef67dac89dfe6ddbb4c63c1f48553f050`.
The windowed receiver selected that archive, ran the native Proof A
precheck and started sealing at 23:45:28 UTC on December 1, 2026.
[Recovered windowed fixture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15552886609)

The receiver completed sealing at 23:52:56 UTC and published the seal
and SP1 verifier during the successful upload step. The 1,111-byte
archive `15552613981` has SHA-256
`5a4cb41bfbb74740fc2d27e9659df5e2ea0ed5f6702ac19de4c5d1e9caa8fece`.
The native checkpoint gate started after the upload.
[Windowed seal archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15552613981)

The native Settlement checkpoint gate succeeded at 00:04:20 UTC on
December 2, 2026. The receiver published the 6,837-byte acceptance archive
`15554712378` at SHA-256
`bcbe50e466149c17d81c517a7916a7a8bca3543f970833d1591a3596e510ede1`
and the 8,733-byte checkpoint archive `15554476242` at SHA-256
`f89071d99152b9e363723c453e41c0a11e55c50732b80e64f26ef86d6c0d6479`.
Replay of the signed checkpoint and refusal without Proof B both passed.
[Windowed acceptance archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15554712378) ·
[Windowed checkpoint archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15554476242)

The receiver generated and verified the registered native Proof B from
00:04:23 to 00:35:12 UTC. The same attempt published the 4,541-byte
archive `15556580829` at SHA-256
`d10054a00a48a3d77ec725874a822548b7afc3c6b1b6d6aab167255a52bc1991`.
The SP1 wrapper started at 00:35:13 UTC after the upload.
[Windowed native Proof B archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15556580829)

#### Confirmed original payout with the windowed verifier

The same attempt verified its SP1 wrapper at 02:31:30 UTC and
retained it in the 469-byte archive `15563342972` at SHA-256
`469d8512c303c00f3023f633355673e0b1fddff30114a7ec23b936a605dbb895`.
It authenticated and opened the 4,500,065,239-byte ciphertext,
confirmed the opened bytes as the original signed transaction in
Bitcoin Core and bound the receipt to the native checkpoint at
02:42:01 UTC. The confirmation command took 630.13 seconds and
peaked at 8,369,224 KiB RSS.
[Windowed SP1 proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15563342972) ·
[Windowed confirmation job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/job/143054052866)

| Field | Recorded value |
| --- | --- |
| Settlement send | `1d1a59323e02bf93189fad820f4954626005543c26bfd088ef572e2011a1989b` |
| Acceptance and eligibility | Momentum 137 and Momentum 166 |
| Registered Proof B bundle SHA-256 | `17b5a7965bb4d2c8bcb5d71fc324b47b49b3df1a0d16c5d5052bebbd3711ce86` |
| SP1 Groth16 proof SHA-256 | `fd8a59a8a9ee12d296c775b33ace98856753b85c39b57ce7175ce33d6c55b1f8` |
| Ciphertext SHA-256 | `fee376b90004b774f3d75d968e5d1ee3051ad9eabe63ad60e788809eef42f746` |
| Signed transaction SHA-256 | `b0067e1c0df282229c5865fc09d5d67f73cda349fff7f9390351c29adb9ef22b` |
| Bitcoin regtest transaction ID | `ec266eec814ebabcc7d90eb25533f1ae6eaaf185270296138a520018d5eff92c` |
| Bitcoin regtest witness transaction ID | `1768e4f4d9f2b205c941ee1be409f7e6cd953bb6070a17ec1a8820922cecf9c7` |
| Bitcoin regtest block hash | `4f935db70a5753d4b76c9400c9324fb6f733f15f65292c0a547dcae093f76253` |
| Payout | 1,000,000 satoshis in block 107 with one confirmation |

The 11,864-byte receipt archive `15564458511` has SHA-256
`508feee40b914526f057960dff1df60c2d140123493c116c1302c14ec124aede`.
GitHub retained the workflow's overall failure from the primary
Groth16 runner communication error. The same-attempt recovery
and hosted release jobs both succeeded.
[Windowed release receipt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727004272/artifacts/15564458511)

Independent hosted run `46797083700`, attempt 1, at
`ae47f0d916e718008da5e4bcacdff70934a5b9f5` verified the archived
Settlement acceptance, 31 header signatures, six cut state paths,
Proof B, the SP1 wrapper and the Bitcoin witness commitment. It
matched the windowed seal and signed transaction digest to the
recorded block. The 4,639-byte replay audit archive `15564553555`
has SHA-256
`9a130c7b118ce47c66222b1aba075731e2dfd49097babfb87cadedaf0ccd219d`.
The archive expires on March 2, 2027.
[Independent windowed replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46797083700/job/143173758685) ·
[Windowed replay audit archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46797083700/artifacts/15564553555)

The optional `praxis_sp1_adaptive_47` dispatch input selects
`praxisSp1Layout: adaptive-47` for a new schema 6 registration. The
registration determines the adaptive Miller verifier and the same
47-row, 128-by-12, 11/8-chunk profile for sealing, opening and replay.
The existing stream measurement used an archived proof and a synthetic
16 KiB payload. The fresh windowed run above confirmed the payout from
its own registration and ciphertext.
[47-row stream measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46740956440/job/142977684398)

Run `46745730290`, attempt 1, at
`1a01cf81613f630a5e7fcab096face2263538503` derived a schema 6
`adaptive-47` registration from the retained Proof B instance. Its
registration SHA-256 was
`cb6c17161fc60e1bdd17248ce95e021cd93890b2d2eb8fea78906f0bc9afcf24`.
It verified the retained SP1 proof, rejected altered table coordinates,
and reproduced the 611,194-coordinate statement and 10,735,282,664-byte
projection for a 16 KiB payload. The command took 375.65 seconds at
10,070,408 KiB peak RSS. It ran in plan-only mode and uploaded zero
artifacts.
[Registered adaptive-47 plan and proof check](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46745730290/job/142994825114)

Run `46746175320`, attempt 1, at
`b83cb60424d074ec3ed9133d812dde31c1829312` encrypted the 16 KiB
fixture under the same registration and wrote a 10,735,282,664-byte
ciphertext in 1,287.867 seconds. Its SHA-256 was
`df97d56ea8bdc8fec1c3bbe4b516538119bab43a0c5009302daaca603cc70279`.
After encryption, it fetched the retained 356-byte SP1 proof at SHA-256
`50dd1922defb91978e9e5d199f436cf6ebcf37343bdf183260eab8bc0eb0826c`.
The opener verified the proof and the full ciphertext digest, and
authenticated all 16,384 original fixture bytes in 3,764.671 seconds.
The opening command peaked at 10,498,932 KiB RSS. The ciphertext
stayed on the hosted runner and the job uploaded zero artifacts.
[Registered adaptive-47 round trip](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46746175320/job/142996436947)

The retained replay checks the successful source step timestamps
for registration, Settlement, Proof B, Bitcoin confirmation and
receipt binding. For a Praxis release it also checks registration
before sealing and seal publication before Settlement. For the SP1
profile it requires a verified Proof A before sealing and a published
SP1 Proof B wrapper between native proof generation and confirmation.
Replay matches each seal or SP1 wrapper archive's creation timestamp
to the upload step for that archive in the pinned attempt.
[Source step selection](../../.github/scripts/fetch-accepted-release.sh)

The live Proof A consumer selects the unique successful Groth16 job
in the same attempt. It matches the archive's creation time to that
job's upload step after proof verification. The recovery archive uses
the same check with the recovery job and its separate artifact name.
[Same-attempt artifact selection](wait-release-artifact.sh)

The default `full` mode uses evidence from the first attempt of the run. It
keeps the stopped devnet state and the original Bitcoin regtest
data on one runner while the separate proof jobs finish. The Groth16 artifact
polling limit is 290 minutes, subject to the release job's total 350-minute
limit. A fresh dispatch starts a new capture, registration and proof journal.

The workflow registers a Taproot key-path payout and checks the pending
authorization against its exact Bitcoin target. It advances the Bitcoin tip
while proving is pending. Once the native checkpoint gate passes, the fixture
rechecks the original funding block and CSV cutoff and publishes the payout
with a relayer's P2A child. The staged Bitcoin regtest uses synthetic source
inputs to check this path. The archived release below uses P2WSH.

The Groth16 job reserves at least 42 GiB of workspace and requires 42 GiB of
combined RAM and swap. The standard Ubuntu runner lost communication in the
consolidation run [46188054797](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46188054797).
Use the manual experiment for a fresh end-to-end result. Bitcoin regtest and
Zeno evidence and Settlement checks cover the consolidation merge checks.

### Archived Groth16 recovery

The `wrapper-replay` mode selected the proposal, verified outer proof and
wrapper from consolidation run `46188054797`, attempt 1. It pinned the
three GitHub archive digests, the executable and outer proof digests, and
the journal from the original proposal manifest. The recovered run used
the dedicated worker's memory, the existing swap reservation and on-demand
FFT mode. It completed the Groth16 proving and verification process in
886.47 seconds at 15,424,160 KiB peak RSS. A separate checker verified the
256-byte proof with the pinned Ziren key and selected journal.
[Recovered wrapper job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46270629715/job/141370512381)

| Recovery record | Value |
| --- | --- |
| Original journal | `53364cf46237a322447d2ef0bb1acc21c1ee4f2ace19ab6ff9df1e4642ffc4c2` |
| Recovered fixture SHA-256 | `067efe910a112e5b6eca8b43edcc45a6131990042606a0d7f22bd8c187274ebd` |
| Proof archive SHA-256 | `f5854caebaa799cb13672531beaee8a6dceb40592c7166b3c095984bc9c94675` |

This mode recovers the earlier proposal's proof. The `full` workflow starts
with a fresh Taproot registration and retains the Settlement acceptance and
signed checkpoint as soon as their records are available. The release result
also requires the native signature and state replay and the Bitcoin receipt.
[Recovered proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46270629715/artifacts/15314621172)

Use `replay_source: proof-gated-46287467338` with `wrapper-replay` to recover
the journal from attempt one of the later proof-gated run. Its Core,
compression and outer jobs succeeded. The runner lost communication
during the final Groth16 step and the devnet release job stopped at the
missing proof. The recovery pins the original executable, outer proof,
proposal manifest and journal. Run `46308876790`, attempt 1, produced a
256-byte proof in 1,083.57 seconds at 15,458,840 KiB peak RSS. The separate
checker verified the proof for the original journal and pinned Ziren key.

| Recovery record | Value |
| --- | --- |
| Original journal | `99c040cc52a77ddb8494ffa03602c0ceec6a1a99d82375e6d88300c91d109fbb` |
| Recovered fixture SHA-256 | `ced9f1a1e80b97638d6a1df68eb012d9de583c1926d98cb6920b6c1ebaa13ec9` |
| Proof archive SHA-256 | `3164f30d68a5ff3af31f10078b2b8db7e7d506ea90dc3792e2c1ef32ba3581a0` |

[Original Groth16 job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46287467338/job/141473864301) ·
[Recovery job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46308876790/job/141490459871) ·
[Recovered proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46308876790/artifacts/15329324609)

### Verified Taproot capture

The [capture run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46225702118)
tested revision `dbc1b47352f09b8760e64b36e8c22862431411c9` on Ubuntu 24.04,
attempt 1. It matched the registered Taproot Bitcoin target to the three-call
proposal and checked the contract authorization proofs against the proposal's
state roots. Bitcoin advanced from regtest height 105 to 106. The resumed
devnet advanced from Momentum 110 to 131, with batch 4 absent from Settlement
at both checkpoints.

| Capture record | Value |
| --- | --- |
| SHA-256 of `target.hex` | `81946e232cd2f127fa21791ea52f7aeba62d2b998fa461d986dcec1e905021fc` |
| [Proposal archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46225702118/artifacts/15296467493) | 7,653 bytes |
| GitHub's archive SHA-256 | `97e9296fd7a5936492baf6a2aebc01c78b51eed2039ad90173107859a5b80b29` |

The run covers proposal capture and resumed-node verification. Batch proving,
Settlement submission and Bitcoin payout belong to the full release workflow.

The manual **Zeno evidence and Settlement checks** workflow accepts
`replay_taproot_capture` to verify this active archive. It checks the original
run, the archive and member digests, the contract state paths and the proposal
journal. The replay reads the archive without extracting it to the workspace.

### Verified run

The [successful workflow](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46082713518)
tested revision `ac9e3c868c63c44528f28c241656782408750db3` on GitHub-hosted
Ubuntu 24.04 runners. The devnet returned receive code `1` for the 256-byte
Groth16 proof submitted with batch 4. The acceptance job retained the same
batch entry and input-chain anchor at the eligible checkpoint. [Settlement and regtest job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46082713518/job/140785191917)

| Checkpoint | Momentum | Batch 4 | Next batch | Consumed inputs |
| --- | ---: | --- | ---: | ---: |
| Pending proposal | 97 | Absent | 4 | 4 |
| Resumed devnet | 118 | Absent | 4 | 4 |
| Accepted by Settlement | 120 | Present | 5 | 7 |
| Eligible under the configured delay | 149 | Present | 5 | 7 |

| Receipt field | Value |
| --- | --- |
| Settlement send | `108aff35b904c98918411483d95870215cfa8f6aae13bb75ab01dae3f9c1731b` |
| Accepted batch post-state root | `8d7ee602328f66bb4b1f843ddbab397a589e43c634236190a26c82b7a05f28a9` |
| Eligible Momentum | `cd646bbe9a5d65980100d966a45a09846b72d9440fb6f3ff5d2061080e8e09ce` |
| Eligible Momentum state root | `9552ae06dee5d8fe9915a83c71822949b870f27f1fa0130624b7a0ee700c44a4` |
| Bitcoin target authorization | `ce1c323055ddde77b4e810a97f9f9bae0f3db8a4f95199fd18eb7f76750246e6` |
| Regtest funding outpoint | `5be4dd66ec28b6efb5d97822d51805c598a17040b519755da1876a6c9ed5f6b7:1` |
| Confirmed regtest transaction | `bf1279d08a4f7115b045e77dd05c41694e80794186be10e8c360e067874f1fc4` |
| Regtest block 103 | `71ddf1f648c8d3c8252947b62d73be04dca2e71f90f5c0530926b1439b9f0f70` |
| Payout | 999,000 satoshis with one confirmation |
| Signed transaction SHA-256 | `e4cb28275d459840252d21b5f25511b55a133c9445c1cc74e515a28411770b60` |

The registration and confirmation logs contain the same SHA-256 for the
signed transaction. Re-encoding the Bitcoin target in the release record
reproduces the contract's authorization commitment. The rendered release
JSON reproduces the checksum reported by the runner.

| File | SHA-256 |
| --- | --- |
| `acceptance.json` | `4625b9db6284f24bb92ec1b2cab1c85c06acdc21d4928cd01014583b683513bb` |
| `fixture.json` | `8a607544b60076189b0d2aae3c5401c91a6820f67638b5836a9417e78743a31c` |
| `release.json` | `9c55b345fba3c395e92be21b794127536f680e0c931957e79d987ac43fdb4edb` |

The workflow retained the proposed contract proofs, the Groth16 fixture, the
Settlement state proofs and the Bitcoin release record. [Proposal evidence](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46082713518/artifacts/15238493491) · [Groth16 fixture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46082713518/artifacts/15244437809) · [Settlement acceptance](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46082713518/artifacts/15244812672) · [Bitcoin release](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46082713518/artifacts/15245135382)

The initial run captured its own proposal. GitHub reported a lost runner
connection during Core proving. The successful run started with a fresh
registration and ran each proof stage on a dedicated runner. [Initial run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46071669878/job/140749819721)
