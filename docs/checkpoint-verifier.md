# Proof B checkpoint profiles

`CheckpointVerifier` constrains both checkpoint authentication and
Settlement eligibility during circuit definition. The release circuit
continues to bind the eligible state to the same Settlement and contract
paths, Bitcoin target and signed transaction digest. A profile is selected
by the circuit source and its registered key. The witness supplies the
data required by that profile.

The existing circuit uses two distinct signers from its fixed three-key
BN254 Edwards roster. Its Settlement entry requires a nonzero submission
height, the accepted status, a zero value in entry word 16, and the original
30-Momentum maturity rule. Its witness layout, registered instance
digests, and key selection are preserved by this extraction.

## Stage 2 checkpoint integration

Momentum-Mahi v5 retires the linear Phase A BFT-DPoS profile. Stage 1
keeps the legacy 10-second consensus and adds the v3 state root.
The Bitcoin checkpoint track depends on Stage 2 and Momentum v4.
[C11 disposition](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/roadmap/hostile-review-v4-disposition.md#L29)
· [Staged rollout](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/roadmap/staged-spork-roadmap.md#L42-L55)

| Stage 2 input | Required reference |
| --- | --- |
| Certified Momentum | The canonical v4 hash preimage and state root, including the new DAG fields. The v4 `seal_qc` sits outside `ComputeHash()` and verifies over the certified Momentum hash. |
| Epoch context | A canonical manifest authenticated at the certified cutoff. Validate producer ordering, registered keys and proofs of possession, checked stake totals, and the QC signer bitmap. |
| Bitcoin checkpoint | The canonical preimage and Taproot output-key vector, the same valid MomentumQC, and accumulated work and burial evidence for the selected policy. |

[v4 wire types](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/specification/virtual-momentum-projection.md#L87-L125)
· [Conformance vector request](https://github.com/0x3639/zenon-consensus-upgrade/issues/11)

The [Stage 2 native fixture](../research/authorization-proof/cmd/phase-a-qc-cost/stage_2_qc_fixture_test.go)
prepares one selected roster and reuses it for two distinct signed hashes.
The controls cover roster ordering, duplicate keys, chain- and
producer-bound proofs of possession, checked 128-bit total stake, and
rejection at exactly two thirds. The manifest encoding, bitmap order and
BLS domains are explicit fixture inputs. Canonical header bytes and the
consensus-authenticated epoch cutoff remain Stage 2 integration inputs.

The [certified checkpoint fixture](../research/authorization-proof/cmd/phase-a-qc-cost/stage_2_checkpoint_test.go)
verifies a real BLS seal over a synthetic header before hashing the
95-byte candidate preimage. The original seal refuses changes to the
chain, epoch, height or final byte of the state root. In the Bitcoin
regtest workflow, the derived digest selects the P2TR output mined by
Bitcoin Core. The independent verifier checks that exact script, the
Bitcoin headers and Merkle proof, and six descendant blocks. It requires
a fresh proof after the same transaction is mined on a heavier replacement
branch and refuses the original proof on that branch. The synthetic
header, selected fixture roster and fixed Taproot internal key scope the
result to the test. Canonical v4 serialization and authenticated epoch
transitions still need upstream conformance vectors. FROST custody
requires separate qualification.

## Historical Phase A evidence schema

The v4 proposal specified a linear profile with a v3 `ParentQC`. The
fields below describe the historical design and the research fixtures.
[Historical Momentum v3 and ParentQC proposal](https://github.com/0x3639/zenon-consensus-upgrade/blob/e59730ae0a59ae3c62cc815de264ca5cb67e3ddd/website/docs/specification/virtual-momentum-projection.md#L102-L140)

| Component | Required data |
| --- | --- |
| Profile and network | Version, Zenon chain identifier and genesis, active FastFinality rules and the selected Bitcoin network. |
| Finalized Momentum | Canonical v3 header at the selected height, its hash and its 32-byte state root. |
| Certificate | Canonical certifying header and its `ParentQC` for the selected Momentum, including epoch, signer bitmap and BLS12-381 aggregate signature. |
| Epoch set | Authenticated validator set root, bitmap ordering, weight totals and proof of the eligible set or its transition from the prior trusted set. |
| Bitcoin anchor | Network genesis, anchored checkpoint preimage and digest, inclusion proof and header evidence for the configured accumulated-work, depth and competing-branch policy. |
| Settlement eligibility | Accepted batch entry under the selected root and the maturity and activation conditions for the selected Settlement profile. |

Allocate a distinct public instance domain and register the Phase A
verification key against it before enabling the profile. The verifier
must authenticate the same height, hash and root supplied to the
release relation. The test-only stub refuses circuit compilation. Phase A
proof generation requires a real QC and anchor verifier with upstream
vectors and applicable dependency audit coverage.

## Proposed Bitcoin checkpoint vector

The reference format uses a 48-byte payload and a 50-byte Bitcoin
`OP_RETURN` script. The payload starts with `ZNN1`, a big-endian
32-bit epoch and a big-endian 64-bit height. The remaining 32 bytes
hold the full SHA-256 digest of this preimage.

```text
"zenon-btc-vault/phase-a-checkpoint" || 00 || 01
|| be_u64(chain_id) || genesis[32]
|| "ZNN1" || be_u32(epoch) || be_u64(height)
|| momentum_hash[32] || state_root[32] || qc_hash[32]
```

The fixture compares a fixed payload vector and changes each bound
field independently. Its Bitcoin Core regtest mines the vector in a
funded transaction, recovers the exact zero-value script after two
confirmations, and checks the transaction inclusion proof. Reconfirming
the same transaction at the same height after a reorg requires the new
block's inclusion proof. The old proof is rejected by the regtest node.

An independent `rust-bitcoin` 0.32.11 fixture computes the expected
checkpoint script from its own pinned source fields and verifies it
against the mined transaction. Changing the source chain ID, the last
byte of the state root or the last byte of the QC digest refuses the
same included transaction. The fixture also checks the raw headers,
fixed regtest difficulty, proof of work and partial Merkle tree.
It pins the regtest genesis, verifies the shared prefix and both
branch suffixes, and selects the candidate with greater accumulated
work. The sample moves the anchor transaction to a replacement block at
height 102. With work 210 versus 208, the selected branch accepts the
replacement proof and refuses the original. The fixture also refuses
an anchor with one confirmation.

The independent check covers the two supplied regtest branches and
the proposed wire format.

## Historical Bitcoin mainnet difficulty

The `verify_mainnet_retarget` option in the Bitcoin regtest workflow
replays the first 32,258 mainnet headers. It requests a 2,580,640-byte
prefix from Electrum's historical header archive and verifies its
SHA-256 digest. The verifier pins mainnet genesis and the historical tip
at height 32,257, checks header links and proof of work, and computes
the expected compact target at each 2,016-block boundary.
[Electrum header archive](https://download.electrum.org/blockchain_headers)
· [Historical tip](https://blockstream.info/block/0000000078bb40a0a5aae645f86e144cab79209726b98d74e2f311c6d31aa52e)

At height 32,256, the target changed from `0x1d00ffff` to
`0x1d00d86a`, matching Bitcoin Core's reference test. The tip at
32,257 retained the new target. The verifier calculated cumulative
work of 138,550,740,245,924 for the fixture. The Phase A integration
still needs the consensus-selected anchor profile, a chain view for
selecting live Bitcoin anchors, and a QC binding the recorded
Momentum and state root.
[Bitcoin Core retarget vector](https://github.com/bitcoin/bitcoin/blob/v32.1/src/test/pow_tests.cpp#L17-L34)

## BLS12-381 pairing measurement

Vault revision `ada8ba82e1060f82de6cfe2339c7fd59d69e8404` measured
the two-pair aggregate-signature equation inside a BN254 R1CS using
gnark v0.16.5 and Go 1.26.8 on Linux amd64. The fixture supplied the
aggregate G1 key and the hash-to-G2 message point as inputs, and included
the G1 and G2 subgroup constraints. The native BLS12-381 and BN254
solvers accepted the synthetic two-signer aggregate and refused a
different message point.
[Measurement source](https://github.com/edgepillar/zenon-btc-vault/blob/ada8ba82e1060f82de6cfe2339c7fd59d69e8404/research/authorization-proof/cmd/phase-a-qc-cost/pairing_test.go)
· [Hosted measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47159291972/job/144441955664)

| Metric | Result |
| --- | ---: |
| R1CS constraints | 871,012 |
| R1CS compilation | 1.98 s |
| Accepted witness solve | 383 ms |
| Rejected witness solve | 344 ms |
| Test process elapsed | 2.79 s |
| Test process peak RSS | 911,264 KiB |

## Binding the signed header

Vault revision `722afe25fdfa92ae2b7aeca3d2f571f9c497c6e7`
added a synthetic 208-byte Momentum v3-shaped preimage. It computes
SHA3-256 and BLS hash-to-G2 inside BN254, binds the public height,
state root and Momentum hash, and checks the two-signer aggregate with
the G2-signature PoP ciphersuite domain. The fixture signs the bare
Momentum hash. The Phase A signing transcript still needs a canonical
upstream definition and vectors.
[V3 preimage and parent certificate](https://github.com/0x3639/zenon-consensus-upgrade/blob/e59730ae0a59ae3c62cc815de264ca5cb67e3ddd/website/docs/specification/virtual-momentum-projection.md#L102-L140)
· [BLS signature ciphersuites](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature-06#section-4.2.3)

| Same CI run | R1CS constraints | Compile | Accepted solve | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Pairing with a supplied message point | 871,012 | 2.31 s | 470 ms | 1,110,188 KiB |
| Header hash, hash-to-G2 and pairing | 2,168,744 | 6.17 s | 1.04 s | 2,299,168 KiB |

The solver accepted the signed header and refused changes to the
public height, public root, and a rehashed header with the original
signature. Peak RSS is measured per test process, including its
witness controls. The Zeno checks workflow exposes both measurements
through the `measure_phase_a_qc` dispatch input.
[Hosted comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47164541245/job/144460885265)

The release verifier still requires authenticated validator selection
and quorum, certified-parent and activation rules, canonical QC
decoding, the Bitcoin anchor, and the Settlement paths.

## Fixed committee and weighted quorum

Vault revision `210c681889bfd37d9709aa58736ceb89d7b1067d` measured
signer selection for eight fixed synthetic BLS keys and weights. The
circuit constrains each public signer bit, sums the selected weights and
derives the aggregate key from the same bits before verifying the signed
header. Total weight is 18 and the strict two-thirds rule requires 13.
[Fixed committee profile](https://github.com/edgepillar/zenon-btc-vault/blob/210c681889bfd37d9709aa58736ceb89d7b1067d/research/authorization-proof/cmd/phase-a-qc-cost/fixed_committee_test.go)
· [Weighted quorum rule](https://github.com/0x3639/zenon-consensus-upgrade/blob/e59730ae0a59ae3c62cc815de264ca5cb67e3ddd/website/docs/specification/system-model-and-crypto.md#L15-L33)

| Same CI run | R1CS constraints | Compile | Accepted solve | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Signed header with a supplied aggregate key | 2,168,744 | 5.75 s | 1.02 s | 2,204,180 KiB |
| Signed header and fixed weighted committee | 2,179,971 | 5.78 s | 1.04 s | 2,352,356 KiB |

The extra 11,227 constraints cover fixed-key aggregation, boolean signer
selection and the threshold check in this fixture. The circuit accepted
weight 13 and refused a valid signature at weight 12. It also refused
the original signature after exchanging two equal-weight signers, and a
signer bit of 2. The measurement uses embedded keys and weights. Dynamic
committee authentication, canonical bitmap decoding, proof of possession,
and full-width stake arithmetic require separate qualification.
[Hosted comparison, attempt 1](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47172087621/job/144487897159)

## Committed committee and full-width weights

Vault revision `584c77188ada2de5a04d13bbda950261069edc96` moved all
eight keys and weights into the witness. The circuit checks the SHA3-256
commitment to the chain identifier, epoch, and ordered key/weight list
against a public digest selected by the verifier. It validates each G1
key and compares `3 * signed_weight > 2 * total_weight` using two
128-bit limbs with carry and a 261-bit comparison. Each weight is a
positive unsigned 256-bit integer.
[Committed committee fixture](https://github.com/edgepillar/zenon-btc-vault/blob/584c77188ada2de5a04d13bbda950261069edc96/research/authorization-proof/cmd/phase-a-qc-cost/committed_committee_test.go)

| Same CI run | R1CS constraints | Compile | First accepted solve | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Signed header and fixed weighted committee | 2,179,971 | 7.64 s | 1.49 s | 2,772,028 KiB |
| Signed header and committed weighted committee | 3,331,160 | 14.94 s | 1.63 s | 3,439,596 KiB |

Two different commitments and weight assignments passed. The test
weights sum to more than 256 bits. A valid signature at exactly
two-thirds failed. Under the original commitment, a changed weight, a
changed epoch, and exchanged unsigned keys also failed.
[Hosted comparison, attempt 1](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47173196147/job/144491890701)

The added 1,151,189 constraints cover the costs of this specific
eight-member profile, including commitment hashing, per-key checks and
wide arithmetic. The digest uses a fixture encoding. The verifier still
needs the consensus-authenticated commitment, epoch transitions, key
registration with proof of possession, canonical QC bytes and the
selected Bitcoin anchor and Settlement rules.

## Full-width committee scaling and ParentQC

Vault revision `2bdb2096c4317f7698df173fe42d79acd25e6161` measured
the committed committee on hosted Linux amd64 with Go 1.26.8 and gnark
v0.16.5. Each size ran in its own process with `GOMEMLIMIT=12GiB`.
Every synthetic member carried a 256-bit weight. At each size the R1CS
accepted a valid weighted quorum and rejected a valid signature below
quorum under the same ordered commitment.

| Pillars | R1CS constraints | Compile | Accepted solve | Peak RSS |
| ---: | ---: | ---: | ---: | ---: |
| 8 | 3,331,160 | 11.19 s | 1.27 s | 3,497,112 KiB |
| 32 | 6,725,220 | 25.87 s | 1.83 s | 6,608,144 KiB |
| 64 | 11,187,669 | 58.20 s | 4.59 s | 11,895,192 KiB |
| 100 | 16,231,609 | 114.00 s | 8.27 s | 13,003,204 KiB |

The same dispatch measured the eight-member committed profile and its
ParentQC successor link in separate test processes with
`GOMEMLIMIT=4GiB`. Peak RSS covers each whole test process.

| Profile | R1CS constraints | Compile | First accepted solve | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Committed committee | 3,331,160 | 11.10 s | 1.22 s | 3,503,084 KiB |
| Committed committee plus ParentQC link | 3,520,340 | 11.93 s | 1.21 s | 3,648,300 KiB |

The successor link adds 189,180 constraints. Its controls reject a
successor's distinct state root in place of the certified parent's root
and reject a wrapping successor height. The 100-member profile
compiled and solved within the hosted runner's memory budget, reaching
12.40 GiB RSS. The Groth16 measurements below cover setup, proving-key
size and verification at the two smaller committee sizes.
[Scaling and ParentQC measurements, attempt 1](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47378336875)

## Groth16 feasibility

The [Groth16 measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47510046919)
uses the full-width committed committee at 8 and 32 members. Each Linux
process compiles the same BN254 R1CS, performs real Groth16 setup, proves
one accepted witness, verifies its public inputs and checks refusal after
changing the public signer set. Serialized key sizes are counted through
`io.Discard`. The measurement process runs inside a 14 GiB cgroup on
the 16 GiB hosted runner. The existing workflow selects it with
`measure_phase_a_qc=true` and `phase_a_groth16=true`.

Attempt 1 at `9ef28f5a1b3b17d43caa6ee7cffe3cd6e811e89e` returned zero
from both proof and component processes at both sizes. Peak RSS covers
the full compile, setup and proving process, including serialization.

| Pillars | R1CS constraints | Compile | Setup | Prove | Verify | Proving key | Verifying key | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | 3,331,160 | 12.67 s | 446.27 s | 21.16 s | 1.490 ms | 708.23 MiB | 4.30 KiB | 6.15 GiB |
| 32 | 6,725,220 | 30.93 s | 860.77 s | 37.30 s | 1.265 ms | 1,387.09 MiB | 5.05 KiB | 10.75 GiB |

[8-member log archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15928287963-phase-a-groth16-8-1.zip)
· [32-member log archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15929067799-phase-a-groth16-32-1.zip)

The following estimates extend the measured slopes of serialized proving
key bytes and peak RSS against R1CS constraint count. The constraint
counts come from the earlier compile-and-solve measurements. Setup and
proving at the larger sizes remain unmeasured. Domain padding and working
set changes can shift the actual costs.

| Pillars | Measured R1CS constraints | Estimated proving key | Estimated peak RSS |
| ---: | ---: | ---: | ---: |
| 64 | 11,187,669 | 2,279.65 MiB | 16.79 GiB |
| 100 | 16,231,609 | 3,288.50 MiB | 23.61 GiB |

### Monolithic circuit and reusable epoch committee proof

Keep the monolithic fixture as the reference for the measured committee
sizes. It recomputes the ordered SHA3-256 roster commitment and checks each
G1 member while proving the weighted quorum, aggregate signature and
certified header. The component runs compile the commitment over canonical
key bytes and the G1 membership checks independently. Each component has
its own byte and field constraints. Use the slopes as estimates of
component cost with shared checks accounted for separately.

| Circuit or component | 8 members | 32 members | Added constraints per member |
| --- | ---: | ---: | ---: |
| Full R1CS | 3,331,160 | 6,725,220 | 141,419 |
| SHA3-256 roster commitment and byte checks | 821,894 | 2,998,520 | 90,693 |
| G1 membership, including curve and subgroup checks | 431,629 | 1,529,465 | 45,743 |

The 64- and 100-member memory estimates exceed the hosted runner
budget for this fixture. Evaluate a reusable epoch proof against the
canonical Stage 2 vector and its checked 128-bit stake bounds. The epoch proof
should authenticate roster order, registered keys and proofs of possession,
subgroup membership, and full-width stake weights against a trusted
transition. A per-checkpoint proof should select the same chain, epoch and
manifest and prove that the signed bitmap, aggregate key and weighted quorum
derive from that roster. It must still bind the QC to the certified
Momentum and state root. The [epoch and checkpoint split](#epoch-and-checkpoint-split)
measures that division for the fixture roster without proofs of possession
or recursion.

## Epoch and checkpoint split

Vault revision `1be6ac43ab8d4044c6c9ecb97b6f40368fce457a` splits the
committed committee into two BN254 circuits over the same fixture roster.
A verifier checks the epoch proof once, records its Poseidon2 commitment
for that chain and epoch, and checks each checkpoint proof against the
recorded commitment.
[Epoch circuit](https://github.com/edgepillar/zenon-btc-vault/blob/1be6ac43ab8d4044c6c9ecb97b6f40368fce457a/research/authorization-proof/cmd/phase-a-qc-cost/epoch_roster_test.go)
· [Checkpoint circuit](https://github.com/edgepillar/zenon-btc-vault/blob/1be6ac43ab8d4044c6c9ecb97b6f40368fce457a/research/authorization-proof/cmd/phase-a-qc-cost/checkpoint_quorum_test.go)

| Check | Monolithic circuit | Epoch circuit | Checkpoint circuit |
| --- | --- | --- | --- |
| SHA3-256 root over the chain, epoch, keys and weights | Each checkpoint | Once per epoch | Not repeated |
| Curve and subgroup membership of each key and its infinity encoding | Each checkpoint | Once per epoch | Not repeated |
| Nonzero 256-bit weights | Each checkpoint | Once per epoch | Through the commitment |
| Poseidon2 roster commitment | None | Computed and public | Recomputed and compared with the public input |
| Signer bits, aggregate key and `3 * signed_weight > 2 * total_weight` | Each checkpoint | None | Each checkpoint |
| Header hash, hash-to-G2 and pairing | Each checkpoint | None | Each checkpoint |

The commitment absorbs a tag, the chain, the epoch and the roster size.
For each member it then absorbs the low 192 and high 189 bits of both key
coordinates and the two 128-bit weight halves. The checkpoint circuit
reads the chain from the signed header. The emulated field range-checks
each 64-bit key limb on first use, so each block of three limbs fixes the
limbs themselves. The pairing still checks the aggregate key in G1.

The epoch circuit accepted two distinct rosters with their commitments.
It refused another roster's commitment, and a changed weight, epoch,
chain or key order under the original root. With a matching root and
commitment, it refused a key outside the G1 subgroup, an off-curve key,
the identity and a zero weight. The checkpoint circuit accepted a weighted
quorum under the commitment computed from the epoch witness. It refused
another roster's commitment, a valid signature at exactly two thirds,
and a changed weight, epoch or order of unsigned keys under the original
commitment. It also refused a validly signed header from another chain
and a key limb carried past 64 bits that leaves the commitment block
unchanged.

The eight-member controls of both circuits passed on hosted Linux in the
same dispatch as the scaling jobs below. The monolithic circuit kept
3,331,160 constraints after its key encoding and weight halves moved into
shared helpers.
[Eight-member controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48409237486/job/148679933799)

### Measured split costs

The `phase_a_profile=split` dispatch input runs each circuit and size in
its own job. The compile-and-solve jobs used Go 1.26.8, gnark v0.16.5 and
`GOMEMLIMIT=12GiB` on hosted Linux amd64. Each accepted a valid witness and
refused a changed one: a changed last weight under the original root for
the epoch circuit, and one signer below the quorum for the checkpoint
circuit. Peak RSS covers the whole test process.

| Pillars | Circuit | R1CS constraints | Compile | Accepted solve | Peak RSS (KiB) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 8 | Epoch | 1,291,371 | 6.58 s | 478 ms | 1,424,408 |
| 32 | Epoch | 4,678,420 | 28.94 s | 1.78 s | 4,644,672 |
| 64 | Epoch | 9,131,481 | 37.35 s | 2.17 s | 8,224,932 |
| 100 | Epoch | 14,164,803 | 66.82 s | 4.00 s | 12,570,352 |
| 8 | Checkpoint | 2,190,697 | 7.06 s | 1.20 s | 2,446,344 |
| 32 | Checkpoint | 2,252,885 | 5.94 s | 1.12 s | 2,375,200 |
| 64 | Checkpoint | 2,335,839 | 6.09 s | 996 ms | 2,452,752 |
| 100 | Checkpoint | 2,429,221 | 6.55 s | 1.12 s | 2,714,608 |

[Compile-and-solve measurements, attempt 1](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48409237486)
· [Run log archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/48409237486-attempt-1-logs.zip)

The checkpoint circuit adds about 2,593 constraints per Pillar. At 100
Pillars it has 15.0% of the monolithic circuit's 16,231,609 constraints.
The epoch circuit adds between 139,158 and 141,127 constraints per Pillar,
close to the monolithic slope of 141,419, because the SHA3-256 root and G1
checks remain in it.

The Groth16 jobs ran the same measurement as the monolithic profile
inside a 14 GiB cgroup with `GOMEMLIMIT=11GiB` and `GOGC=50`. Each completed
process performed real setup, proved one accepted witness and verified it.
Verification refused the epoch proof with a changed commitment and the
checkpoint proof with the commitment of a roster whose last weight differs.

| Pillars | Circuit | R1CS constraints | Compile | Setup | Prove | Verify | Proving key | Verifying key | Peak RSS |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 8 | Epoch | 1,291,371 | 9.20 s | 235.12 s | 10.99 s | 2.094 ms | 280.22 MiB | 2.14 KiB | 2.48 GiB |
| 32 | Epoch | 4,678,420 | 32.60 s | 851.88 s | 40.10 s | 2.144 ms | 1,021.18 MiB | 2.14 KiB | 7.87 GiB |
| 64 | Epoch | 9,131,481 | 46.30 s | 1,211.19 s | 56.25 s | 1.654 ms | 1,999.47 MiB | 2.14 KiB | 11.58 GiB |
| 8 | Checkpoint | 2,190,697 | 6.28 s | 294.83 s | 16.99 s | 1.292 ms | 523.42 MiB | 3.27 KiB | 4.67 GiB |
| 32 | Checkpoint | 2,252,885 | 6.51 s | 340.34 s | 19.02 s | 1.421 ms | 533.52 MiB | 4.02 KiB | 4.54 GiB |
| 64 | Checkpoint | 2,335,839 | 6.96 s | 346.11 s | 19.59 s | 1.434 ms | 546.98 MiB | 5.02 KiB | 4.66 GiB |
| 100 | Checkpoint | 2,429,221 | 6.98 s | 355.45 s | 19.84 s | 1.361 ms | 562.12 MiB | 6.14 KiB | 4.77 GiB |

[Groth16 measurements, attempt 1](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48409243853)
· [Run log archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/48409243853-attempt-1-logs.zip)

Epoch measurement logs by Pillars: [8](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16338017207-phase-a-groth16-epoch-8-1.zip) · [32](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16339335523-phase-a-groth16-epoch-32-1.zip) · [64](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16339531649-phase-a-groth16-epoch-64-1.zip) · [100](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16339410199-phase-a-groth16-epoch-100-1.zip).
Checkpoint measurement logs by Pillars: [8](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16337382898-phase-a-groth16-checkpoint-8-1.zip) · [32](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16338317324-phase-a-groth16-checkpoint-32-1.zip) · [64](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16337941245-phase-a-groth16-checkpoint-64-1.zip) · [100](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16338061225-phase-a-groth16-checkpoint-100-1.zip).

The 100-Pillar epoch process compiled 14,164,803 constraints in 75.74 s.
During setup, 13 minutes 28 seconds after compilation, the session inside
the measurement scope was terminated and the job failed with exit code
143. The process reported no setup result or peak RSS. The termination
came long before the 52-minute process timeout and the 64-minute step
timeout. The log does not name the cause. The measured epoch trend below
places the expected peak above the 14 GiB scope.
[100-Pillar epoch job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48409243853/job/148679955307)

### Extrapolated epoch proof at 100 Pillars

This estimate extends the epoch circuit's measured slopes between 32 and
64 Pillars to its measured 100-Pillar constraint count. The slopes are
0.874 KiB of peak RSS and 230.36 bytes of serialized proving key per
constraint. Setup and proving at this size remain unmeasured. Both sizes
use a 2^24 evaluation domain, but working set changes can shift the
actual cost.

| Pillars | Measured R1CS constraints | Estimated proving key | Estimated peak RSS |
| ---: | ---: | ---: | ---: |
| 100 | 14,164,803 | 3,105.23 MiB | 15.78 GiB |

### Outcome of the split

The split brings the per-checkpoint proof for 100 Pillars well within the
hosted runner. It needed 4.77 GiB and a 562.12 MiB proving key, compared
with an estimated 23.61 GiB for the monolithic circuit. The once-per-epoch
proof still carries the SHA3-256 root and G1 checks. It completed at 64
Pillars with 11.58 GiB but did not complete at 100 Pillars inside the
14 GiB scope. A 100-Pillar epoch proof therefore needs a runner with more
memory or a further division of the roster hashing across proofs. The
[segmented epoch proof](#segmented-epoch-proof) measures that division.

A verifier must accept a checkpoint commitment only from a verified epoch
proof for the same chain and epoch. The split adds a second verifying key
and one epoch proof per epoch. These measurements verify the two proofs
separately and do not measure recursion. The fixture roster still lacks
producer addresses, proofs of possession, the canonical Stage 2 manifest
encoding with its 128-bit stake bounds, and authenticated epoch
transitions. The commitment encoding and tag are fixture choices.

### Segmented epoch proof

Vault revision `d20dfd0f8e8836f75a165b70383a46b69bcda3d4` divides the
100-Pillar epoch proof into four segment proofs of 25 members each.
[Segment circuit](https://github.com/edgepillar/zenon-btc-vault/blob/d20dfd0f8e8836f75a165b70383a46b69bcda3d4/research/authorization-proof/cmd/phase-a-qc-cost/epoch_segment_test.go)

Each segment applies the epoch circuit's member checks to its members: curve
and subgroup membership of the key, the infinity encoding and a nonzero
weight. Both circuits call the same helper. A segment continues the SHA3-256
sponge with gnark's Keccak-f[1600] permutation, XORing each input byte into
the state and permuting after every 136-byte block. It also continues the
Poseidon2 roster commitment from its chaining value. Between two segments,
the state is the 25 Keccak lanes, with the bytes absorbed since the last
permutation already XORed in, and the Poseidon2 chaining value. The number
of absorbed members fixes how many bytes are buffered in the lanes.

The boundary between two segments is one public value: the Poseidon2 digest
of a tag, the number of absorbed members, the 25 lanes and the chaining
value. The next segment receives the lanes and chaining value as private
inputs and recomputes this digest. It decomposes each lane into range-checked
bytes, which bounds the lane below 2^64.

| Segment | Members | Public inputs |
| ---: | ---: | --- |
| 0 | 0 to 24 | Chain, epoch, outgoing boundary |
| 1 | 25 to 49 | Incoming boundary, outgoing boundary |
| 2 | 50 to 74 | Incoming boundary, outgoing boundary |
| 3 | 75 to 99 | Incoming boundary, SHA3-256 root, Poseidon2 commitment |

The last segment pads and finalizes SHA3-256 and compares the digest with
the public root. It exposes the same Poseidon2 commitment as the epoch
circuit, so the checkpoint circuit is unchanged. Each position has its own
circuit and keys. A verifier checks each segment proof with the key of its
position and requires each incoming boundary to equal the outgoing boundary
of the previous segment. It then records the last segment's commitment for
the chain and epoch of the first segment, after comparing the claimed root
with the root it selected for them.

The eight-member controls divide the fixture roster into four segments of
two members, so the two middle segments have the same public inputs.
Chaining the native sponge and commitment through the boundaries reaches the
standard library's SHA3-256 root and the epoch circuit's commitment. Each
segment accepted its witness, and the last segment accepted that root and
commitment. The segments also accepted a roster whose two middle segments
were exchanged, under that roster's own root. They refused:

- the third segment's witness at the second position;
- the exchanged middle segments under the original root;
- a changed chain under the original outgoing boundary;
- a changed lane or chaining value under the original incoming boundary;
- a changed lane or chaining value under its own recomputed boundary, in
  the last segment;
- a lane exceeding 64 bits under its own recomputed boundary, with the
  byte decomposition hint replaced so that the lane's recomposition
  constraint decides;
- a changed outgoing boundary;
- a changed weight under the original outgoing boundary, and in the last
  segment under the original root;
- a key outside the G1 subgroup, the identity key and a zero weight.

The eight-member controls passed on hosted Linux in the same dispatch as
the segment jobs below. The epoch circuit kept 1,291,371 constraints after
its member checks moved into the shared helper.
[Eight-member segment controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48424618412/job/148734767039)

#### Measured segment costs

The `phase_a_profile=segmented` dispatch input runs each segment of a
100-Pillar roster in its own job. The compile-and-solve jobs used Go 1.26.8,
gnark v0.16.5 and `GOMEMLIMIT=12GiB` on hosted Linux amd64. Each segment
accepted its witness from the chained full-width roster. It refused the same
witness after the weight of its last member changed, under the original
outgoing boundary or, for the last segment, under the original root. Peak
RSS covers the whole test process.

| Segment | Members | R1CS constraints | Compile | Accepted solve | Peak RSS (KiB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 to 24 | 3,573,790 | 18.13 s | 1.21 s | 3,647,476 |
| 1 | 25 to 49 | 3,673,506 | 15.68 s | 934 ms | 3,889,536 |
| 2 | 50 to 74 | 3,673,506 | 25.49 s | 1.28 s | 3,814,376 |
| 3 | 75 to 99 | 3,668,710 | 18.04 s | 1.06 s | 3,715,760 |

[Compile-and-solve measurements, attempt 1](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48424618412)
· [Run log archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/48424618412-attempt-1-logs.zip)

The four segments hold 14,589,512 constraints together, 424,709 or 3.0%
more than the epoch circuit's 14,164,803 at 100 Pillars. The Keccak work is
unchanged: the first segment absorbs 23 blocks, the middle segments 24 each
and the last segment 23 blocks and the padded final block, the same 95
permutations as the epoch circuit. The excess is the fixed overhead that
each segment circuit repeats, and the boundary digests.

The Groth16 jobs ran the same measurement as the other profiles inside a
14 GiB cgroup with `GOMEMLIMIT=11GiB` and `GOGC=50`. Each process compiled
its segment, performed real setup, proved the accepted witness and verified
it. Verification refused the first segment's proof with a changed outgoing
boundary and each later segment's proof with a changed incoming boundary.
Every process returned zero.

| Segment | R1CS constraints | Compile | Setup | Prove | Verify | Proving key | Verifying key | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 3,573,790 | 20.00 s | 519.45 s | 20.06 s | 1.614 ms | 715.26 MiB | 1.14 KiB | 5.71 GiB |
| 1 | 3,673,506 | 26.20 s | 613.60 s | 24.92 s | 2.019 ms | 730.49 MiB | 0.55 KiB | 6.04 GiB |
| 2 | 3,673,506 | 22.02 s | 548.29 s | 22.03 s | 1.855 ms | 730.52 MiB | 0.55 KiB | 5.87 GiB |
| 3 | 3,668,710 | 27.48 s | 612.66 s | 25.09 s | 2.099 ms | 729.67 MiB | 1.55 KiB | 6.04 GiB |

[Groth16 measurements, attempt 1](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48424623407)
· Segment jobs: [0](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48424623407/job/148734781188)
· [1](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48424623407/job/148734780690)
· [2](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48424623407/job/148734781152)
· [3](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48424623407/job/148734781180)
· [Run log archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/48424623407-attempt-1-logs.zip)

Segment measurement logs: [0](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16343794043-phase-a-groth16-epoch-segment-0-100-1.zip) · [1](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16344643432-phase-a-groth16-epoch-segment-1-100-1.zip) · [2](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16343943642-phase-a-groth16-epoch-segment-2-100-1.zip) · [3](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/16346320262-phase-a-groth16-epoch-segment-3-100-1.zip).

The four proving keys hold 3,047,106,260 bytes, or 2,905.95 MiB, together.
Summed over the four jobs, setup took 2,294.00 s and proving 92.10 s. The
jobs ran in parallel on separate runners, and the longest process ran for
666.75 s from compilation to the refused control.

#### Outcome of the segmentation

Every segment proof of the 100-Pillar epoch completed inside the 14 GiB
scope, with at most 6.04 GiB of peak RSS. The undivided epoch proof did not
complete at that size; the earlier extrapolation placed it at 15.78 GiB with
a 3,105.23 MiB proving key, and those two figures remain estimates. The
segmentation costs 3.0% more constraints, four verifying keys instead of
one, four proofs per epoch and the boundary comparisons in the verifier.
The checkpoint proof and its commitment are unchanged.

The segment size of 25 keeps each circuit below a 2^22 evaluation domain.
A verifier must check all four proofs and their links before it records
the commitment. These measurements prove and verify each segment
separately and do not aggregate the proofs or measure recursion. The
fixture limitations of the epoch circuit apply to the segments unchanged.
