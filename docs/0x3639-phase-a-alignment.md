# Vault checkpoint alignment with Momentum-Mahi v5

This note compares Vault's Phase A checkpoint fixtures with the Momentum-Mahi
specification at `242c63c567ad69dcd7388043a6b904a30e62a3e4`. The shared
deliverable is a canonical checkpoint acceptance vector covering the Zenon
certificate, the authenticated epoch roster and the Bitcoin commitment.
The v5 disposition retires the linear Phase A BFT-DPoS profile. Stage 1
adds the v3 state root on the unchanged 10-second DPoS schedule. The
Bitcoin checkpoint track follows Stage 2 and its v4 certificate. Vault's
synthetic v3 ParentQC fixtures provide historical cost and binding evidence.
[Reviewed upstream revision](https://github.com/0x3639/zenon-consensus-upgrade/tree/242c63c567ad69dcd7388043a6b904a30e62a3e4)
· [C11 disposition](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/roadmap/hostile-review-v4-disposition.md#L29)
· [Staged rollout](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/roadmap/staged-spork-roadmap.md#L42-L55)

## 1. Bitcoin checkpoint commitment

| Profile | Bitcoin commitment | Relevant boundary |
| --- | --- | --- |
| Historical 44-byte v4 proposal | `ZNN1` + epoch (4B) + height (8B) + 16B state root prefix + 12B QC hash prefix | The two truncated fields have separate generic collision bounds of roughly 64 and 48 bits. |
| Vault 48-byte fixture | `ZNN1` + epoch (4B) + height (8B) + one full 32B SHA-256 digest | The digest commits to the full chain context, Momentum hash, state root and QC hash. The generic collision work factor is roughly 2^128. |
| Current v5 proposal | A BIP341 output key that commits to an upstream checkpoint preimage | The source specifies full-width Momentum and state-root hashes, Bitcoin burial and a matching authenticated QC. |

[Historical v4 wire fields](https://github.com/0x3639/zenon-consensus-upgrade/blob/e59730ae0a59ae3c62cc815de264ca5cb67e3ddd/website/docs/bitcoin-l2/trust-minimized-btc-bridge.md#L144-L151)
· [Current v5 Taproot proposal](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/bitcoin-l2/trust-minimized-btc-bridge.md#L134-L147)

The 48-byte fixture is a reproducible direct-commitment profile with a four-byte
payload increase over v4. Its source vector uses chain 1777, epoch 9, height 144
and consecutive byte ranges for genesis, Momentum hash, state root and QC hash.
The corresponding 50-byte script is `6a30` followed by this payload.

```text
5a4e4e310000000900000000000000908ad330b54b3b3f320d14a06f986fa0b71a8a425e71db77f608539f00a4ce778b
```

The Bitcoin Core regtest and rust-bitcoin 0.32.11 checks cover this script,
its containing transaction, the proof of work and the winning of two supplied
branches after a reorg. The historical mainnet run checked 32,258 headers,
including the first changed target at height 32,256 (`0x1d00d86a`). These
checks support the direct-commitment vector and historical header arithmetic.
[Wire vector](../tests/test_phase_a_anchor.py)
· [Bitcoin regtest and historical retarget](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47231337836/job/144698932525)

For the v5 profile, publish the exact checkpoint preimage and one accepted
Taproot output-key vector. The current prose calls the preimage 88 bytes and
the listed fields total 95 bytes. Pin the field lengths, chain ID width,
TapTweak domain, internal key and script bytes alongside the QC. Keep
Bitcoin chain selection, burial, and the conflicting-QC rule in the same
conformance suite.

## 2. Momentum and authenticated epoch context

The upstream Stage 1 v3 format specifies the 208-byte hash preimage and its
32-byte `StateRoot`. The v5 draft specifies a v4 `seal_qc` field, outside
`ComputeHash()`, with epoch, signer bitmap, compressed G2 signature and an
optional FROST signature. The Vault ParentQC cost fixture authenticates a
synthetic certificate over a v3 parent and checks that a consecutive
successor references that exact parent. The selected state root belongs
to the certified header.
[Upstream Momentum wire types](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/specification/virtual-momentum-projection.md#L87-L125)
· [ParentQC fixture](../research/authorization-proof/cmd/phase-a-qc-cost/parent_qc_link_test.go)

The Stage 2 integration needs interoperable bytes for v4, including the
exact hash preimage, BLS signing transcript and hash-to-curve domain,
bitmap bit order and unused bits, and compressed point decoding. The
v4 `author_bitmap` and QC `signer_bitmap` encode separate sets. A
negative vector should hold the v4 certificate and its certified hash
fixed and substitute a distinct state root from another header.

The upstream draft orders eligible Pillars by producer identity and defines
strict `3 * signed > 2 * total` with checked 128-bit arithmetic. It specifies
a BLS proof-of-possession message bound to chain ID, address and public key.
The verifier needs a canonical manifest commitment and an authenticated
epoch-transition proof from a trusted cutoff, with registration and proof of
possession checked before admitting keys. Cover stale epochs, reordered
members, duplicate keys and boundary quorum.
[Upstream ordering, weights and PoP](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/specification/system-model-and-crypto.md#L15-L33)
· [PoP and certified terminal cutoff](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/specification/system-model-and-crypto.md#L79-L90)

## 3. BN254 cost of BLS12-381 certification

| Pillars | R1CS constraints | Compile | Accepted solve | Peak RSS (KiB) |
| ---: | ---: | ---: | ---: | ---: |
| 8 | 3,331,160 | 11.19 s | 1.27 s | 3,497,112 |
| 32 | 6,725,220 | 25.87 s | 1.83 s | 6,608,144 |
| 64 | 11,187,669 | 58.20 s | 4.59 s | 11,895,192 |
| 100 | 16,231,609 | 114.00 s | 8.27 s | 13,003,204 |

The individual measurements use full-width 256-bit synthetic stakes.
The v5 draft specifies checked 128-bit weight arithmetic. Treat these
measurements as fixture costs and size a v4 circuit against the canonical
v4 header, manifest, stake bounds and signature transcript.
The eight-member ParentQC successor link adds 189,180 constraints.
The resulting 3,520,340-constraint profile compiled in 11.93 s, solved
the first accepted witness in 1.21 s and reached 3,648,300 KiB peak RSS.
The 100-member process measured 12.40 GiB peak RSS for compilation and
solving. For a proving service, measure key size, setup and proving
latency and compare against an epoch authentication proof that can be
reused across checkpoints. The [epoch and checkpoint split](checkpoint-verifier.md#epoch-and-checkpoint-split)
proved a 100-Pillar checkpoint in 4.77 GiB on a hosted runner. Its
100-Pillar epoch proof did not complete inside the 14 GiB measurement scope.
Four chained [epoch segment proofs](checkpoint-verifier.md#segmented-epoch-proof)
of 25 Pillars each proved the same roster with at most 6.04 GiB.
[Measurement method and results](checkpoint-verifier.md#full-width-committee-scaling-and-parentqc)
· [Exact hosted attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47378336875)

## 4. Lane A PTLC and Taproot adaptor

On the isolated `go-zenon-v1@124b4ced` node, a confirmed `PointTypeBIP340`
lock preceded each Bitcoin spend. Both nonce parities used Taproot MuSig2 and
a zero-fee TRUC v3 parent, whose fee child spends the counterparty's own
output. The recipient's separate extraction process consumed the active
regtest block's raw transaction witness and validated the 32-byte scalar
against the locked point. The node confirmed the recipient's exact ZNN credit.
The controls checked the unfinished witness, changed sighash, wrong point, and
abandoned nonce session. A withheld completion left the depositor's CSV refund
and the Zenon locker’s reclaim available.
[Lane A CI on main](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47377699137)
· [Locked adaptor dependencies](../research/lane-a-adaptor/Cargo.lock)

Seven [Signet pilots](lane-a-signet-pilot.md) ran the Bitcoin leg on the public
Signet, with wall-clock Momentums on an isolated Zenon chain. Six of them
repeated the payout and four the refund. Since the fourth each party has run
[its own program](architecture-decisions.md#lane-a-operators), and in the last
one on a machine of its own.

Before it signs, the depositor checks that the Zenon lock
[outlasts its refund](architecture-decisions.md#lane-a-lock-order). Before it
completes the payout, the counterparty checks that the funding is buried and that
the payout [fits before the refund](architecture-decisions.md#lane-a-disclosure).
The harness budgets Bitcoin inclusion and confirmation against CSV and
time for the Zenon claim against `ExpirationTime`. A completed signature
can expose the scalar to anyone with the presignature before confirmation.
The recipient fixture uses a confirmed block lookup and the timing tests
cover Bitcoin and Zenon branch changes. After the Zenon unlock, the
`reorg_after_disclosure` scenario of the [Lane A workflow](../.github/workflows/lane-a-ptlc.yml)
disconnects the payout block. The counterparty then sends the same signed parent
with a fee child that pays more. The payout must reconfirm at its original
height before CSV maturity, and the depositor's refund must stay non-final
until then. A deployment needs explicit mempool and reorg assumptions, durable
signer state policy and independent cryptographic review.

## Upstream issue

The request below was filed on 2026-12-09 as
[0x3639/zenon-consensus-upgrade#11](https://github.com/0x3639/zenon-consensus-upgrade/issues/11).
The filed issue is the reference. This section keeps the request as it was
drafted.

**Publish Stage 2 Momentum v4 and v5 Bitcoin checkpoint conformance vectors**

The v5 rollout places Bitcoin checkpoints after Stage 2. Please publish
a v4 `seal_qc` fixture and its authenticated epoch context, along with the
exact Bitcoin preimage and one accepted Taproot output key and script.
The checkpoint prose says 88 bytes and the field widths sum to 95.
[Reviewed checkpoint definition](https://github.com/0x3639/zenon-consensus-upgrade/blob/242c63c567ad69dcd7388043a6b904a30e62a3e4/website/docs/bitcoin-l2/trust-minimized-btc-bridge.md#L134-L147)

- **Candidate Bitcoin vector.** Use the ASCII bytes of `ZNN_CKPT_V5`,
  big-endian chain ID 1777 (4 bytes), epoch 9 (8 bytes), height 144
  (8 bytes), Momentum hash `00..1f`, and state root `20..3f`.
  That sequence is 95 bytes and has SHA3-256 digest
  `6f0f6a3e517acd302266b9718d88312c8ce5d4addded35c83e8c01a6c6adf1c0`.
  The linked vector uses BIP341's NUMS point H
  (`50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`) as the
  internal key, so nobody can spend the output through the key path. Its output
  key has odd parity and is
  `9f942293e9e9d1b1a0ddd79416d7cab619b029da85ae9519c2e6b642243accc3`.
  The script is `5120` followed by that key. Please confirm the canonical
  encoding and publish an upstream output-key vector with its matched QC.
  [Candidate bytes and TapTweak](https://github.com/edgepillar/zenon-btc-vault/blob/main/research/phase-a-bitcoin-spv/tests/stage_2_taproot_candidate.txt)
- **QC and epoch vector.** Include the v4 hash preimage, canonical
  `seal_qc` and bitmap, BLS transcript and hash-to-curve domain, and
  manifest anchored at the certified epoch cutoff. Identify the signed
  state root and include bitmap and point decoding checks.
- **State-root substitution vector.** Keep a valid v4 QC fixed and
  substitute the root of another header. Require refusal. Vault's
  historical v3 ParentQC fixture exercises the analogous binding.
  [Vault control](https://github.com/edgepillar/zenon-btc-vault/blob/dc24f9e118f5e9612ce354c3147e28fee1328004/research/authorization-proof/cmd/phase-a-qc-cost/parent_qc_link_test.go)
- **BN254 cost data.** At 8, 32, 64 and 100 members the synthetic circuits
  have 3.33M, 6.73M, 11.19M and 16.23M constraints. Groth16 was measured
  at 8 and 32 members, with peak RSS of 6.15 and 10.75 GiB and proving keys
  of 708.23 and 1,387.09 MiB. The 64- and 100-member figures are
  compile-and-solve measurements. A production conformance vector can
  inform which roster checks belong in a reusable epoch proof.
  [Compile-and-solve run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47378336875)
  · [Groth16 run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47510046919)
