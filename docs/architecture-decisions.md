# Vault architecture decisions

## Research branch status

- [PR #19](https://github.com/edgepillar/zenon-btc-vault/pull/19) merged the
  isolated multi-asset contract and Phase 1 handoff at `7dca093`.
- [PR #20](https://github.com/edgepillar/zenon-btc-vault/pull/20) is frozen at
  [`vault-payable-ziren-2026-12-05`](https://github.com/edgepillar/zenon-btc-vault/tree/vault-payable-ziren-2026-12-05).
  The isolated devnet accepted the seven-call batch at Momentum 140. The
  same run verified Proof B and confirmed both original Bitcoin packages.
  [Pinned run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47475563957)
- The [research archive tag](https://github.com/edgepillar/zenon-btc-vault/releases/tag/vault-research-archive-2026-12-04)
  preserves the retired branch tips, including earlier payable experiments
  and the frozen Praxis lab.

[Multi-asset and payable evidence](evidence-history.md#multi-asset-and-payable-evidence)
records the exact revisions and the remaining release checks.

The [multi-asset fixture](../research/zeno-multi-asset-vault/contract/src/lib.rs)
admits L1 ZNN and QSR deposits. After checking the Bitcoin refund-key
authorization, the isolated devnet registrar assigns each
`(funding_txid, funding_vout)` to one caller within the immutable contract.
The [handoff](../research/zeno-multi-asset-vault/README.md) checks the
assignment and registered deposit before each authorization. Production
needs independent Bitcoin funding authentication, an outpoint policy across
contract deployments and governed asset admission.

For the isolated refund path, the registrar records the Bitcoin script-path
refund after six descendant blocks. The contract clears the payout
authorization and issues one Settlement outbox refund to the admitted L1
depositor. The handoff follows that message to the depositor's L1 receive.
Production needs a policy for Bitcoin reorganizations after that receive.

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

The [Lane A lockfile](../research/lane-a-adaptor/Cargo.lock) pins `musig2 0.4.1`
and `secp 0.7.0` with the `secp256k1` backend for the regtest prototype.
Production signers need a constant-time backend and a version-matched audit of
adaptor operations and nonce handling. The prototype signer accepts the Taproot
payout that its coordinator supplies. A production signer must check the payout
destination against its own policy before it signs. The counterparty keeps the
adaptor secret only in process memory. If it stops after the Zenon lock exists,
the swap cannot complete, and both sides recover through the CSV refund and the
PTLC reclaim after their timeouts. Each signer keeps a marker for every public
nonce it published or accepted. The markers must last as long as the signing
key. A long-running signer would scope them by session and remove them only when
it retires that key. An exact `libsecp256k1-zkp` release or
an equivalent backend is a candidate when that coverage is established.
[Pinned MuSig2 features](https://github.com/conduition/musig2/blob/5a09b1197b1b5c621a5a9abc60fa95fa84a1da30/Cargo.toml#L33-L38)
· [Review request](https://github.com/edgepillar/zenon-btc-vault/pull/23#issuecomment-7396003212)

The existing module lock pins gnark and gnark-crypto. Groth16,
curve arithmetic, EdDSA constraints and Keccak-f come from
upstream. The circuit uses the existing fixed-length SHA3
adapter to encode the protocol fields. The upstream audit
catalog covers selected components and revisions. Review of the
exact dependency revisions and this release composition remains
open. [Upstream audit catalog](https://github.com/Consensys-Incorporated/gnark#audits)

Proof B pins gnark `v0.16.5` (`6c651a1`) and gnark-crypto
`1b28c4e97311`. Least Authority's September 2024 Linea Phase 1
report covers selected constraint and curve packages at verification
revisions `3a0fa0f3` and `703a260c`, respectively. Comparing Git
blob IDs finds changes in all four retained top-level Go implementation
files in `constraint/bn254`, with one older file removed. All ten
top-level non-test Go files in each of `ecc/bn254`, `ecc/bls12-377`
and `ecc/bw6-761` differ at the Vault pin. The comparison excludes
tests and nested packages and establishes source differences only.
[Linea report, scope and revisions](https://leastauthority.com/wp-content/uploads/2024/12/Least-Authority-Consensys-Linea-ProverCryptography-Phase-1-Initial-Audit-Report.pdf#page=4)
· [gnark comparison](https://github.com/Consensys-Incorporated/gnark/compare/3a0fa0f316437854d56bf10a1e75811df9697f46...6c651a19662077489e8ac7a4b356d05a45a2ca46)
· [gnark-crypto comparison](https://github.com/Consensys-Incorporated/gnark-crypto/compare/703a260c2f991d01e245adf53d20f76af4210c5f...1b28c4e97311e794ff62652e118e446ba6239de5)

The Worldcoin report covers the generated Solidity Groth16 verifier.
Linea Phase 2 covers its PLONK recursion and selected gnark code at
`7512178a`. The Vault uses native Groth16 and BLS12-377 → BW6-761
→ BN254 recursion. Review of that verifier, the registered keys and
public inputs at each recursion layer, and the Vault release composition
remains open.
[Worldcoin report](https://leastauthority.com/wp-content/uploads/2023/08/Worldcoin_Groth16_Verifier_in_EVM_Smart_Contract_Final_Audit_Report.pdf#page=4)
· [Linea Phase 2 report](https://leastauthority.com/wp-content/uploads/2024/12/Least-Authority-Consensys-Software-Inc.-Linea-zkEVM-crypto-beta-v1-Final-Audit-Report.pdf#page=4)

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
