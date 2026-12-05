# Payable Settlement batch inputs

This experiment prepares the input statement for a multi-asset validity
proof. Settlement selects the next admitted domain ordinals using its
existing batch range selector. The experimental reader checks the source
send and confirming Momentum for each ordinal. It reconciles the native
deposit asset and amount with the assigned record.

The executor reads the same calls through its pinned canonical input
decoder. The experiment compares both public journals and ending input-chain
links for batches of 1, 2, 7 and 64 calls with interleaved global indices.
The vectors include ZNN and QSR deposits and calls without a deposit.
The controls check amount and asset binding, omitted ordinals and
out-of-order inputs.

The hosted check also rebuilds the immutable multi-asset module from
[PR #19 revision `063eb81`](https://github.com/edgepillar/zenon-btc-vault/tree/063eb81102b4646d49fed1cde66925f6e7123e44/research/zeno-multi-asset-vault/contract) and uses
the native executor to deploy it and buy storage. The fixture starts from
the resulting state and executes seven calls in one batch using synthetic
accounts and outpoints. Two registrations credit ZNN and QSR separately.
Both authorizations succeed, and the foreign owner, wrong asset and
repeat authorization calls revert. The replay reconstructs the pre-state
from the captured leaves and requires the same complete commitment.
It refuses a missing interior call and a changed pre-state leaf.

This uses a separate journal domain from the archived three-call proof.
The hosted run retains a bounded synthetic witness. Its first Ziren
replay returned the same public journal and rejected four modified
witnesses. [Synthetic replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46905009234/job/143544670062)

The devnet capture funds two Bitcoin Core regtest outpoints, deploys the
same WASM into a new chain-69 domain, and pauses the executor after the
four setup inputs. It verifies that the seven subsequent calls are
admitted and unconsumed at a v3 Momentum observed on two local nodes.
The replay checks the four accepted setup batches and the assignments'
proofs before it writes the candidate commitment and journal. The cold
checkpoint includes only the disposable Zenon chain databases.
[Devnet capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46907572606/job/143553856186)

The [research workflow](../../.github/workflows/research-replays.yml)
provides separate dispatch profiles. `payable-capture` publishes a fresh
proposal and checkpoint. `payable-guest` replays the source-pinned
archived proposal. `payable-capture-guest` captures a fresh proposal and
checks the pinned guest against it in the same workflow attempt.

`payable-paired-capture` also saves the two signed synthetic regtest
packages and their original funding blocks. A wallet-disabled regtest
node restores the tip and checks both packages before the Zenon capture.
The release manifest binds the Bitcoin handoff to the proposal and
checkpoint from that attempt.

`payable-paired-replay` verifies the three original archives from the
[paired capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47438495555).
The replay binds each archive to its successful upload step, checks both
manifests and compares the target bytes. It restores the funding blocks in
wallet-disabled Bitcoin Core and checks the two signed parent and sponsor
packages without broadcasting them. `payable-paired-replay-historical`
uses the same procedure for the
[archived capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46930351236).
The job reconstructs both authorization paths from the payable replay,
matches the original signed packages, and computes the Proof B registration
instance. The historical replay checks the resulting registration digest
and instance against the original published evidence.

`payable-paired-core` uses the replay's verified proposal as input to the
pinned guest. The guest must reproduce the recorded journal before the
dedicated Core runner starts. Its proof manifest carries the proposal,
checkpoint and Bitcoin archive identities and the paired manifest digest
alongside the registration evidence archive and instance for later
Settlement and release checks.

`payable-paired-core-input-audit` checks the guest's retained Core input
archive against the original proposal and registration before recursion.
It compares the witness bytes, hashes the host, checks the guest pins, and
retains the input manifest digest in a small receipt.

`payable-paired-core-recovery` can use that audited archive after the
original Core attempt fails without a proof upload. The new proof records
its own run and the original input lineage. To select a recovered proof for
recursion, record its verified producer run, job, revision, attempt and
archive identity in `proving.recoveryProof` in `paired-capture.json`.
The `artifact` object records the archive's `id`, `bytes` and `sha256`.
The selector compares them to the successful upload before download.
Compression reconstructs the original input manifest from the recovered
proof receipt before verifying the proof.

`payable-paired-native-check` restores that same checkpoint, verifies the
Proof B registration archive, and rederives the payable proposal and
journal before checking the Settlement cursor. It can run while the paired
Core proof is being produced.

`payable-paired-recursion` requires the completed paired Core attempt.
Each recursion stage checks the exact paired capture and registration
identity. Compression matches the returned Core proof manifest to the
[audited Core input manifest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47447216775/job/145439659016).
The Settlement job restores the checkpoint from that capture
and retains the signed acceptance checks with the paired proof lineage.
After the offline checks pass, the acceptance archive includes a submission
receipt binding the exact Proof A fixture and signed cut to the original
Proof B registration for downstream witness construction.
The Proof B job verifies the signed acceptance and Proof A again before
proving the registered two-payout instance. The Bitcoin job checks the
Proof B upload and receipt against the original acceptance and witness,
then verifies Proof B before confirming the original packages on
wallet-disabled regtest. A retry of the Bitcoin job can reuse the
verified Proof B from its successful producer attempt.
`paired-confirmation-historical` exercises the same confirmation entry
point using the pinned archived Settlement and Proof B. It verifies both
original signed transactions on a restored, wallet-disabled regtest node.

In the combined profile, the guest job verifies the successful capture
job, the archive ID and SHA-256 returned by its upload, and the host
journal. Both guest profiles check the compiled ELF and verification key
and require the guest's journal to match the host's. Rerun all jobs for
the combined profile to produce evidence for a new attempt. The
statement conformance check runs on ordinary pull requests and pushes.

The `payable-core` profile uses the proposal verified by both jobs of the
[combined run at `4809e6a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47421673840).
It rebuilds the qualified guest and host, then transfers the host,
witness and input manifest to a dedicated Core runner. The prover checks
the manifest and input digests, verifies the proof and its journal after
reading the proof file back, and uploads the proof with its source and
capture identifiers.
The hosted prover and verifier run in separate systemd units with memory
and CPU limits that reserve resources for the Actions runner. The
`payable-core-runner-check` profile verifies those limits and process exit
propagation on the hosted runner.

The `payable-recursion-tools` profile verifies the retained Linux x86-64
compressor and wrapper. It checks their producer run, archive SHA-256,
manifest and individual binary hashes, then runs the wrapper against the
payable guest key. [Tool producer](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46922071821/job/143606191633)

The `payable-recursion` profile requires a successful Core proof for the
qualified capture. The [original Core attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47431756688/job/145391897557)
lost communication with the hosted runner before it could upload a proof.
It checks the Core manifest against the original proposal archive before
compressing the proof. The outer and Groth16 jobs verify the previous
manifest, proof digest and pinned tools. The final fixture binds the
original journal, guest key and pinned Groth16 verification key. A failed
job can resume with successful producer outputs from an earlier attempt of
the same workflow run. Each consumer verifies the producer attempt,
successful upload step, artifact digest and proof manifest. The Settlement
job verifies that fixture's source and manifest, restores the original checkpoint,
and submits the proof to the isolated devnet. Its receipt binds the
accepted and eligible batch entries, cursor and payable input anchor.
The Settlement job retains the eligible header and 30 signed
successors with the batch, cursor and payable anchor proofs. After
shutdown it independently verifies the Momentum signatures, state
proofs and Groth16 fixture. The `payable-signed-replay` profile exercises
that offline verifier against the pinned archived acceptance.

The `payable-restore-check` profile verifies the proposal and cold
checkpoint from the qualified capture, restores the disposable devnet,
and compares the rederived proposal, journal statement and assignment
proofs byte for byte with the recorded inputs.

The `payable-native-check` profile installs the payable validity method on
the pinned disposable node. It compares the journal at the retained
height, Momentum hash and state root across two restored nodes, and
requires their input-chain ends to agree. The submission preflight checks
the admitted range, pending batch and unchanged cursor across the
restart. The node conformance tests
exercise the proofless and historical-proof refusal paths before state
advances.

## Qualification of the paired path

| Stage | Revision | Recorded result |
| --- | --- | --- |
| Statement conformance | `4129b67` | The pinned node and executor checks passed in the [PR workflow](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47450498929/job/145450729249). |
| Capture and registration | `f85ea15` and `26c7d47` | The [capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47438495555/job/145409753458) retained the proposal, checkpoint and Bitcoin handoff. The [paired replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47440946098/job/145418213064) checked the original signed packages and recorded the Proof B instance. |
| Native preflight | `a6dfa42` | The [paired native check](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47443522910/job/145427061790) rederived the proposal and checked the unconsumed Settlement range on the restored devnet. |
| Archived release | `2ebeed6` | The [historical confirmation](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47445281701/job/145433049169) verified archived Proof A and Proof B and confirmed both original signed payouts on wallet-disabled regtest. |
| Fresh paired Core proof | `4129b67` | The [recovery attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47457887459/job/145475857221) verified a 400,439,271-byte Core proof from the original audited inputs. The retained [proof archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47457887459/artifacts/15913691160) matches the original input manifest and the paired registration. |

Fresh paired acceptance requires a verified Core proof, a Groth16 fixture
bound to the guest and verifier keys, and an accepted Settlement receipt
bound to the registered Proof B instance. The same lineage must reach both
original signed payouts on regtest. The [evidence history](../../docs/evidence-history.md#multi-asset-and-payable-evidence)
records the archived proof-bearing payable submission.

[Zeno Phase 2 outline](https://github.com/Zeno-L2/zeno-docs/blob/d74ba1fc4b01583af0daf33a2dedfc84ea2b9419/phase-2/SPEC.md)
