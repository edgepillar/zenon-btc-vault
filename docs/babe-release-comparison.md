# BABE compatibility for the paired Vault release

The comparison uses the SP1 Groth16 wrapper of the same 13-path Proof B
that authorized two original Taproot payouts in Bitcoin regtest.
It preserves the public journal binding to the registered instance and
native Proof B key digest. The acceptance, proof, and payout evidence
come from the isolated Zenon devnet and Bitcoin regtest experiments.
[Native Proof B](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47014554731/job/143940649394)
· [SP1 producer](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47032125371/job/143999721762)
· [Payout evidence](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47032125371/job/144064237490)

## Integration decision

**PARKED (Blocked on Licensed & Audited Open BABE Backend).**

Resume BABE experiments and integration after identifying a publicly
reviewable backend, confirming its reuse license, and verifying a report
for the exact revision that covers setup, garbling, opening, and the
release binding used by Vault.

The `babe-archive` workflow profile replays the retained projected proof.
The historical generator and the byte-for-byte rebuild are available at
their original Git revisions. [Profile producer workflow](https://github.com/edgepillar/zenon-btc-vault/blob/fbd85bbc33d0268aeba14d8f2b2cd056c36b4094/.github/workflows/zeno-babe-proof-profile.yml)
· [Reproduction workflow](https://github.com/edgepillar/zenon-btc-vault/blob/fe1c5cc8deee8051feaadd483af05f8cb9a02461/.github/workflows/zeno-babe-proof-profile.yml)

## Relation and encoding

The native 196-byte gnark Proof B carries a Pedersen commitment and its
proof of knowledge. The 356-byte SP1 outer proof has three Groth16 points
and a header. Its pinned verifier has five public inputs in this order:
program key, journal hash, exit code, recursion root and nonce.
The Vault verifier checks the header and fixes the exit code and nonce
to zero. It derives the journal hash from the release instance and
native Proof B key digest. [SP1 verification and input construction](https://github.com/edgepillar/zenon-btc-vault/blob/a0c0399b57b5d77f2249d42089d243d50d596c93/research/authorization-proof/cmd/release-proof/release_sp1.go#L43-L104)
· [SP1 header and points](https://github.com/edgepillar/zenon-btc-vault/blob/a0c0399b57b5d77f2249d42089d243d50d596c93/research/authorization-proof/cmd/release-proof/release_sp1.go#L261-L285)

The profile test verified the exact archived proof and key with the
pinned Vault verifier before re-encoding them for Arkworks. The Vault
checks rejected changes to the instance, native Proof B key digest,
exit code, and nonce. Arkworks accepted the original five-input
statement and the three-input specialization with the same proof.
The specialization removes the two coefficients multiplied by the
pinned zero scalars. The remaining inputs keep their original order.
Arkworks rejected the same proof with a different journal input.

Run `47136477009`, attempt 1, tested source
`1b42323dcc52134a10cb3f5956a2d1675bf3b06d` with g16 at
`0834f30d37c143b322de4f37505ef968d23c6b7c` and Rust 1.90.0.
The compressed Arkworks verification key for the projected profile has
SHA-256 `266855bae4c07be24ca07dc0045eee86d9d28464f5104255d80415bacbac0300`.
It retains the original setup assumptions and needs its own registered
profile identity. [Exact proof-profile job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47136477009/job/144359841473)

This slot order matches the arity of the public GOAT BABE derivative,
which assigns its Ziren program key and recursion root to the two static
slots and its journal digest to the dynamic slot. Its artifact generator
embeds the dynamic base point from the bundled Ziren verification key.
The Vault would need artifacts generated for its own projected key and
qualification of the resulting setup and Bitcoin challenge paths. The upstream
`babylonlabs-io/g16` example in this branch evaluates the Boolean
Groth16 circuit used as a BitVM3 baseline. BABE uses a different
construction with linear pairing witness encryption and garbling.
[GOAT input layout](https://github.com/GOATNetwork/bitvm-gc/blob/8e9a7aceb9d3b016d31eccb64c1fcf51fc139704/verifiable-circuit-babe/src/utils.rs#L10-L34)
· [GOAT artifact generator](https://github.com/GOATNetwork/bitvm-gc/blob/8e9a7aceb9d3b016d31eccb64c1fcf51fc139704/verifiable-circuit-babe/src/bin/generate_artifacts.rs#L22-L35)
· [g16 baseline](https://github.com/babylonlabs-io/g16/blob/0834f30d37c143b322de4f37505ef968d23c6b7c/README.md)
· [BABE paper](https://eprint.iacr.org/2026/065)

## Decision table

| Profile | Evidence and resources | Qualification |
| --- | --- | --- |
| Frozen Praxis, same paired Vault instance | Adaptive-47 sealed 10,735,269,348 bytes from the registered payload. Opening and Bitcoin regtest confirmation took 42 min 10 sec. | Exact original ciphertext and two Taproot packages verified on the hosted run. These timings include the confirmation step. |
| g16 Boolean Groth16, projected SP1 inputs | Accepted the original proof. 10,866,754,522 total gates, including 2,918,467,330 nonfree gates. Evaluation took 161.19 s at 210,908 KiB peak RSS. | Streaming Boolean evaluation of the release relation. Garbled artifact generation, protocol setup and Bitcoin dispute execution require distinct evidence. [Hosted measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47136477009/job/144359841473) |
| BABE paper, reference Groth16 | 22.16 MiB per retained setup artifact in the honest-setup benchmark. The paper also reports separate cut-and-choose costs. | The paper inputs, setup assumptions, fee rates and hardware apply to that benchmark. Vault proof setup and opening size and latency remain to be measured. |
| GOAT deferred binding | About 6.4 GiB of retained prover data with 181 candidates and seven selected instances, plus 6.7 GB of shared circuit files. | Published variant at its own parameters. A Vault run would require its own artifact generation, workspace peak and participant storage measurements. [GOAT measurements](https://hackmd.io/@goatresearch/HkKp2g1Zfl) |
| Babylon public testnet | Signet vault and Sepolia application. Published challenge and disputed response windows are 432 and 108 Bitcoin blocks. | These windows and payout paths belong to Babylon's vault profile. Vault's current six-block refund fixture needs a dedicated dispute and refund design to support this path. |

[Frozen Praxis archive](https://github.com/edgepillar/zenon-btc-vault/tree/c735e313f08854c14b393a3e3be4f584f6209bd6)
· [Actual Praxis seal and replay run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47032125371/job/144064237490)
· [BABE benchmark §9](https://docs.babylonlabs.io/papers/BABE_Research_Paper_Jan_2026.pdf#page=44)
· [Babylon testnet protocol parameters](https://docs.babylonlabs.io/trustless-bitcoin-vault/testnet-info/protocol-parameters/)
· [Vault refund constant](https://github.com/edgepillar/zenon-btc-vault/blob/4282af798adec57c86766142143021d65ae3f49a/regtest_taproot.py#L25)

The first g16 attempt verified and exported the original statement and
then stopped at a Rust output-type inference error before evaluation.
The successful attempt added the explicit Boolean result type.
[First attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47135954009/job/144357985004)

## Cut-and-choose storage at the 100-bit target

The paper bounds the two-party setup error by `1 / C(N, M)` for
`N` candidates and `M` finalized instances. Its 2,268/4 benchmark and
Babylon's published 307/6 testnet configuration each give about 40
bits under that formula. The 100-bit rows below use the smallest
integer `N` for which `C(N, M) >= 2^100`. [BABE §9.2](https://docs.babylonlabs.io/papers/BABE_Research_Paper_Jan_2026.pdf#page=46)
· [Published testnet parameters](https://docs.babylonlabs.io/trustless-bitcoin-vault/testnet-info/protocol-parameters/#off-chain-coordination-parameters)

The model multiplies the reported 22.16 MiB serialized artifact size
by the instance counts for eight sessions. Retention covers all eight
finalized sets. The sequential setup column includes one full batch
of candidates alongside seven previously finalized sets. The estimates
cover instance bytes. A real run must measure shared and temporary
files, serialization changes and available disk separately.

| Candidates | Finalized | Setup bits | Retained GiB | Sequential GiB |
| ---: | ---: | ---: | ---: | ---: |
| 307 | 6 | 40.010 | 1.039 | 7.553 |
| 2,268 | 4 | 40.000 | 0.692 | 49.687 |
| 311,453 | 6 | 100.000 | 1.039 | 6,740.946 |
| 526 | 16 | 100.040 | 2.770 | 13.807 |
| 276 | 20 | 100.076 | 3.462 | 9.002 |
| 188 | 24 | 100.060 | 4.155 | 7.704 |
| 128 | 32 | 100.221 | 5.540 | 7.618 |
| 156 | 27 | 100.122 | 4.674 | 7.466 |

The per-selection minimum is 7.466 GiB. For at most eight selections,
a union bound requires `C(N,M) >= 8 * 2^100` for a combined 100-bit target.
The minimum is 159 candidates and 28 finalized instances per selection,
with 4.848 GiB retained and a 7.682 GiB sequential peak. This leaves
2.318 GiB of a 10 GiB target for other files. A 5 GiB target requires a
different schedule under these assumptions. Finalized instances also
affect the Bitcoin dispute payload. [Calculation](../research/babe_setup_budget.py)

## Setup input archive

The qualification workflow writes the compressed Arkworks verification
key, original three proof points, and ordered array of three field
scalars. It reloads and verifies those serialized files before g16
evaluation. The manifest records the source archive and proving run,
Vault instance and native Proof B key, qualified source revisions, and
SHA-256 and byte counts of the three members. The projected key must
match the previously verified key digest before upload. This provides
a small, reproducible input for an authorized BABE setup.

Run `47139186220`, attempt 1, at
`fbd85bbc33d0268aeba14d8f2b2cd056c36b4094` verified the serialized
profile and evaluated the same g16 circuit in 158.28 s. It uploaded
584 bytes of profile data and a 1,184-byte manifest in a 1,788-byte
archive. The manifest SHA-256 is
`95100f94959a018c77c37cae7ca95136df64e0e7e04387b711f678ff1e1499ed`.
The hosted ZIP SHA-256 is
`bcfd49f767ba1d3c7d95f5156d24e7036625a957b82fcde1b3a7675397eef003`.
The original Actions artifact expires on 3 March 2027. The profile archive
link points to its permanent copy.
[Profile production and replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47139186220/job/144369668964)
· [Profile archive](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15743151262-vault-sp1-projected-profile.zip)

The archive replay binds the three public inputs to the registered
instance, native Proof B key digest and pinned SP1 values. Run
`47205436236` rederived the profile from the original verified SP1 proof.
The projected key, proof and input files matched all 584 archived bytes.
[Archive replay workflow](../.github/workflows/research-replays.yml)
· [Byte-for-byte reproduction](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47205436236/job/144608177580)

## Public pairing equation

The archive replay at `578dba4` split the verification key's input
point into fixed program and recursion terms and a journal term. The
sum matched Arkworks' prepared input. Its BABE target
`Y = e(alpha, beta) + e(X, gamma)` matched `e(A, B) - e(C, delta)`
for the original Vault proof. The equation and Arkworks both refused a
changed journal and a changed proof point `A`. This verifies the public
equation for the registered statement. Setup and opening remain subject
to the release gate below. [BABE §4](https://docs.babylonlabs.io/papers/BABE_Research_Paper_Jan_2026.pdf#page=20)
· [Hosted archive replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47166086493/job/144466436887)

## Release gate

The Taproot regtest gate runs an opening operation between two checks
of the same funding outpoint, funding block and refund window. The
current operation authenticates the registered withdrawal in the
synthetic outbox and returns the registered signed transaction.

A secret-opening profile must authenticate the release statement for
the same funding outpoint and destination. The qualified signing
backend must bind its 32-byte result to the registered adaptor point
and exact Taproot signing session before it returns any signed payload.
A Bitcoin dispute profile also needs evidence of its dispute graph
and the confirmed outcome authorizing the same release.

BABE's prover uses a decrypted message in the response to a challenge.
The published unchallenged payout follows a Bitcoin timelock. Vault
integration must qualify that transaction graph, including a valid
contested claim, a stopped invalid claim and safe refund behavior.
[BABE §6.1](https://docs.babylonlabs.io/papers/BABE_Research_Paper_Jan_2026.pdf#page=35)
· [Babylon redemption flow](https://docs.babylonlabs.io/trustless-bitcoin-vault/use-for-lending/withdraw-and-redeem/#step-3-wait-for-the-challenge-period)

The decision to integrate BABE depends on an auditable implementation
and reproducible setup for the projected statement, an exact-instance
regtest with both challenge outcomes, and storage measurements covering
retained participants, shared files and temporary workspace. Babylon's
public audit statement describes its vault system. The exact g16 and
candidate BABE revisions used on a Vault release need their audit scopes
checked separately. [Babylon audit statement](https://docs.babylonlabs.io/trustless-bitcoin-vault/faq/)

Babylon lists BaBe reviews by Sherlock, ABDK and ZK Security. Its
toolkit identifies the backend protocol in the `btc-vault` repository
and its WASM build pins a separate facade. The backend source and
version-matched audit report could not be verified from those public
references. [Babylon's audit scope](https://governance.aave.com/t/arfc-onboard-native-btc-as-collateral-to-aave-v4-via-babylon-trustless-bitcoin-vaults/25845)
· [Pinned toolkit scope](https://github.com/babylonlabs-io/babylon-toolkit/blob/64cd6f4807a3c4ab87d1cd4184ed35a08487c7c9/SECURITY.md#L48-L55)

## GOAT qualification status

GOAT's publication links to `feat/goat-bitvm3`, inspected at
`c23130a65d0790405060edca56c5a5ea736d729b`. The node dependency
examined above points to `8e9a7aceb9d3b016d31eccb64c1fcf51fc139704`.
Neither tree supplies a repository license file or declares a license
in the BABE crate manifest. The published bridge state-machine review
concerns the node. Permission to reuse the BABE crate and audit coverage
of its exact setup, garbling and opening path remain unverified.
[GOAT publication](https://hackmd.io/@goatresearch/HkKp2g1Zfl)
· [Published branch snapshot](https://github.com/GOATNetwork/bitvm-gc/tree/c23130a65d0790405060edca56c5a5ea736d729b)
· [Pinned BABE manifest](https://github.com/GOATNetwork/bitvm-gc/blob/8e9a7aceb9d3b016d31eccb64c1fcf51fc139704/verifiable-circuit-babe/Cargo.toml#L1-L5)
· [GOAT state-machine review](https://www.goat.network/news/model-checking-the-goat-bitvm3-bridge)
