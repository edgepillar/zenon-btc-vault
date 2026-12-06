# Workflow consolidation and evidence history

PR #16 consolidated the baseline into [Bitcoin regtest](../.github/workflows/regtest.yml),
[Zeno evidence and Settlement checks](../.github/workflows/zeno-checks.yml), and the
[end-to-end release](../.github/workflows/zeno-release-e2e.yml). The current
research workflows also include [replays](../.github/workflows/research-replays.yml)
and the [Lane A adaptor prototype](../.github/workflows/lane-a-ptlc.yml).
The end-to-end run
builds its proving tools from pinned source into empty caches. Each proof stage
uses output from the current workflow run and checks its digest before use.
The merge checks for PR #16 are Bitcoin regtest and Zeno evidence and
Settlement checks. The [manual release experiment](../research/zeno-validity-devnet/README.md#running-the-manual-release-workflow)
has a separate evidence requirement for a fresh devnet and regtest release.

The [pre-consolidation tree](https://github.com/edgepillar/zenon-btc-vault/tree/5eb82c39991fa79568d9534e0f73bdc39fc9e469/.github/workflows)
preserves the experiment workflows with their original retention periods.
Their downloadable artifacts remain subject to the original expiration dates.
The recorded outcomes and source identities below also apply after expiration.

| Experiment | Retained evidence |
| --- | --- |
| Bitcoin registration, fees and competing spends | [PR #1](https://github.com/edgepillar/zenon-btc-vault/pull/1), [PR #2](https://github.com/edgepillar/zenon-btc-vault/pull/2), [PR #3](https://github.com/edgepillar/zenon-btc-vault/pull/3) |
| Devnet withdrawal and Bitcoin payout binding | [Captured withdrawal](../research/zeno-withdrawal/README.md), [Withdrawal authorization](withdrawal-authorization.md), [Contract authorization](../research/zeno-contract-authorization/README.md) |
| Native execution replay and Groth16 authorization | [Execution replay](../research/zeno-execution-replay/README.md), [Authorization proof](../research/authorization-proof/README.md) |
| Full batch proof, Settlement receive and input-chain journal | [Full batch](../research/zeno-batch-proof/README.md), [Settlement proof](../research/zeno-settlement-proof/README.md), [Validity statement](../research/zeno-validity-statement/README.md) |
| Fresh proof-bearing SubmitBatch and registered release | [Live validity](../research/zeno-validity-devnet/README.md), [Release evidence audit](../research/zeno-release-audit/README.md) |
| Native checkpoint and offline signature replay | [Native checkpoint](../research/zeno-native-checkpoint/README.md) |
| Mainnet header sample | [Observation and scope](../research/mainnet-readiness/README.md), [Original workflow](https://github.com/edgepillar/zenon-btc-vault/blob/066b29b30adbec3aaf62b9497869545752bfa39f/.github/workflows/mainnet-readiness.yml) |

## Multi-asset and payable evidence

| Scope | Revision | Verified result |
| --- | --- | --- |
| Bitcoin caller on `main` | `8c35603d40a9c233e1c0903e058d3cad26a27669` | The pinned caller matches the PR #19 fixture byte for byte. Bitcoin Core regtest checks two payouts from synthetic authorizations. [Main regtest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47379925143) |
| PR #19 contract and Phase 1 handoff | `063eb81102b4646d49fed1cde66925f6e7123e44` | The pinned SDK executes both caller-scoped vaults. The hosted isolated devnet checks Phase 1 Settlement paths against its selected checkpoints. Bitcoin Core regtest confirms both original Taproot payouts. [Technical review](https://github.com/edgepillar/zenon-btc-vault/pull/19#issuecomment-7370888078) · [Hosted handoff](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46892305108/job/143499333897) |
| PR #20 statement and native replay | `65e8fa987716d0ae3d03ddf31229c51b11b3366d` | The node and executor derive matching journals and input-chain links for 1, 2, 7 and 64 calls. The native executor replays the PR #19 WASM in a seven-call batch. The technical review ran at `d5e769e`. The later revision expands CI path filters. [Technical review](https://github.com/edgepillar/zenon-btc-vault/pull/20#issuecomment-7370948717) · [Hosted statement check](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47142875723/job/144382871998) |
| PR #20 devnet capture | `65e8fa987716d0ae3d03ddf31229c51b11b3366d` | The isolated chain verifies admission of seven unconsumed calls after four accepted setup batches. The host derives the candidate commitment and journal. [Hosted capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47142876032/job/144382871241) |
| PR #20 guest execution | `65e8fa987716d0ae3d03ddf31229c51b11b3366d` | The pinned Ziren guest reproduces the host journal from the archived proposal below. [Hosted guest check](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47142876045/job/144382886567) |
| Archived paired payable acceptance | `eb6b4bd2d15517119ab80fb33145adcb13b1b38c` | Groth16 recovery and the isolated payable Settlement submission succeeded in the recovery run. The original attempt failed at its Groth16 job. [Recovery submission](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47012441839/job/143933776915) · [Original attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46978917384/job/143916315488) |
| Archived paired payout cutoff replay | `19789abac08d2c24a56d1afda0b7038d289983d7` | Replays the pinned payable acceptance and Proof B, then checks the original paired payouts at the CSV cutoff and after a funding reorg on Bitcoin regtest. [Cutoff replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47324672599/job/145012649833) |

The guest check consumes the
[14,932-byte proposal archive](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46907572606/artifacts/15622162656)
from producer revision `df417f016e275443c8680155f8166ddfeda2fa00`,
run `46907572606`, attempt 1. Its SHA-256 is
`ff41356de911d5cc658f94815a484bb3f1f2813743d9ce62fd159ecb4f0bbc7e`.
GitHub's retention window ends on 1 January 2027 at 15:18:45 UTC.
A newer devnet capture has its own source and artifact identity.

PR #19 merged at [`7dca093`](https://github.com/edgepillar/zenon-btc-vault/commit/7dca093842a71a21d2a8f679c01a7f429249558d).
PR #20 is frozen at [`vault-payable-ziren-2026-12-05`](https://github.com/edgepillar/zenon-btc-vault/tree/vault-payable-ziren-2026-12-05) (`f22973f`).
The [fresh Settlement receipt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47475563957/artifacts/15924035145) records a 256-byte Groth16 proof and seven consumed calls at Momentum 140.
The [earlier paired regtest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47469603898/job/145514717389) confirmed the original payouts from the archived acceptance.
The frozen run then [verified Proof B](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47475563957/job/145606294659)
and [confirmed both original payout and sponsor packages](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47475563957/artifacts/15928052471)
on walletless Bitcoin regtest for that same Settlement acceptance.

For the multi-asset release, the remaining checks include authenticated
checkpoint selection, funding ownership, one payout per Bitcoin outpoint and
refund reconciliation. A fresh proof-bearing run against the reconciled
payable integration needs its own guest, key, input range, and acceptance
receipt bindings. The archived paired acceptance uses its frozen revisions.
The archived three-call proof uses a separate journal domain.

## Historical proving tool archives

| Artifact | Source revision | Archive SHA-256 |
| --- | --- | --- |
| [Core prover](https://github.com/edgepillar/zenon-btc-vault/actions/runs/45983864343/artifacts/15191636225) | `97175d393548b23d1afbbc5e127159b7d943f362` | `da3a368f90bca1b51c8fa398937d28ba4b38217280229948ba7b7a2256814edb` |
| [Compressor](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46026102217/artifacts/15212891808) | `7f4591481b2c9ea6b35afccc8b895ea0e4f20942` | `7340ed78fc477a53c77be7b809e1106bb33a0427ad79bdb320b617c74cf46dea` |
| [Wrapper](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46026102217/artifacts/15212787070) | `7f4591481b2c9ea6b35afccc8b895ea0e4f20942` | `9a7610bad71a333f3eba4a020438a6e8dde7184e2b68baba20bf99d013a6e25d` |

In run `45983864343`, attempt 1, the statement job built and checked the Core
prover. The later proof job lost runner communication and the attempt ended
in failure. The preserved tool belongs to the successful statement job.
In run `46026102217`, attempt 1, the tools job built and checked both binaries.
[Statement job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/45983864343/job/140454345462) ·
[Proof attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/45983864343/job/140458911997) ·
[Tools job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46026102217/job/140597785715)

## Go toolchain pins

| Go version | Workflow use | Pin |
| --- | --- | --- |
| `1.23.12` | Settlement overlay tests | Tests the pinned go-zenon module on its declared Go 1.23 series. |
| `1.25.4` | Manual Ziren tool and MIPS guest builds | Matches the guest build's Go pin. The workflow checks the reproduced guest ELF digest and guest key. |
| `1.26.0` | Archived release and signature checkers, manual devnet release, execution replay overlay | Keeps the qualified checker and replay toolchain. The execution job selects this version explicitly for its replay build. |
| `1.26.8` | Authorization proof verification | Matches the version declared by the authorization proof's `go.mod`. |

## PR #16 closeout checklist

- [ ] Confirm Bitcoin regtest and all three Zeno check jobs pass on the final
  PR source and record the run links. Record the manual release status separately.
- [ ] Confirm the consolidation is on `main`, with the pinned source, original
  run identifiers and retained archive digests linked from this history.
- [ ] Map the tips of PRs #1–#15 and their evidence to the consolidated tree or
  preserved refs. Confirm ownership and preservation before closing the PRs or
  deleting their retired branches.
- [ ] Reconcile the [public research brief](https://edgepillar.com/zenon-btc-vault-research/)
  with the published revision and its verified results. Keep the archived
  proof results and the fresh manual release status tied to their own revisions.
