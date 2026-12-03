# Vault architecture decisions

## Fixed-recipient Bitcoin vault

The Taproot fixture uses a cooperative 2-of-2 MuSig2 key path
and a depositor-only relative CSV refund. The cooperative
transaction pays the registered recipient and carries a zero-sat
P2A anchor. A relayer uses a separate confirmed input to sponsor
the TRUC package. The release check also verifies the funding
outpoint and the block that confirmed it before enforcing the CSV
cutoff. [Withdrawal policy](withdrawal-policy.md#taproot-regtest-profile)

## Release proof boundary

Proof A covers the Zeno batch replay and execution journal.
Settlement verifies Proof A and records the accepted batch. The
offline checkpoint check authenticates the selected devnet
Momentum, its successor segment and the Settlement state paths.
The release runner replays these checks before constructing the
Proof B witness. [Native checkpoint evidence](../research/zeno-native-checkpoint/README.md)

Proof B binds the accepted Settlement entry and the contract's
stored authorization to the Bitcoin target. BLS12-377 proofs
cover sparse Merkle path segments. A BW6-761 proof aggregates
those segments, and a BN254 Groth16 proof binds the aggregated
paths, batch eligibility, checkpoint and Bitcoin target.
The circuit uses the fixture's public two-of-three authority
roster. The offline runner separately verifies the native devnet
records. [Release circuit](../research/authorization-proof/cmd/release-proof/release_circuit.go)

The registered profile selects a public instance and pins its
verifying key before submitting the batch to Settlement. The
instance commits to the contract, authority roster, registered
Bitcoin target and digest of the signed transaction. The verifier
uses the expected instance, key digest and proof bundle digest.
The proof bundle's own key cannot replace the registered key.
[Prepared setup](../research/authorization-proof/cmd/release-proof/prepared_setup.go)

| Boundary | Required check |
| --- | --- |
| Before Settlement submission | Fix the funded Taproot target, signed bytes digest, proof instance and verification key. |
| After Settlement acceptance | Replay Proof A, the checkpoint and the contract authorization under the accepted root. |
| Before Bitcoin broadcast | Verify Proof B against the registered instance and key, then check the funding block, unspent output, empty mempool and CSV window. |
| After Bitcoin confirmation | Bind the receipt to the proof bundle, checkpoint, registration and exact signed transaction digest. |

The dedicated proof-gated regtest mode checks refusal when the
proof is missing before proving. It then verifies the selected
proof and confirms the registered payout. The runner and the
party that prepared the cooperative signatures still have access
to the fully signed transaction. [Proof-gated runner](../vault_evidence/native_proof_regtest.py)

## Verification and dependencies

The existing module lock pins gnark and gnark-crypto. Groth16,
curve arithmetic, EdDSA constraints and Keccak-f come from
upstream. The circuit uses the existing fixed-length SHA3
adapter to encode the protocol fields. The upstream audit
catalog covers selected components and revisions. Review of the
exact dependency revisions and this release composition remains
open. [Upstream audit catalog](https://github.com/Consensys-Incorporated/gnark#audits)

The Zeno checks workflow tests key pinning and can replay the
retained Taproot proof with changed-instance, commitment and
transcript controls. The end-to-end workflow offers
`registered-proof-gated` for a fresh isolated devnet and
regtest run. The two workflows retain their existing baseline
profiles. [Zeno checks](../.github/workflows/zeno-checks.yml) ·
[End-to-end release](../.github/workflows/zeno-release-e2e.yml)

The setup and authority roster are test fixtures. Independent
Zenon consensus finality, production setup and confidential
release remain open. The frozen Praxis history records the
witness-encryption experiments and their qualification limits.
[Praxis lab archive](https://github.com/edgepillar/zenon-btc-vault/tree/c735e313f08854c14b393a3e3be4f584f6209bd6)
