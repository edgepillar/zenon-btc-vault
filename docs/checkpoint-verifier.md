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

## Proposed Phase A evidence schema

The Phase A profile would carry the following fields. The upstream
canonical encodings and activation context determine its final wire
format. [Momentum v3 and ParentQC](https://github.com/0x3639/zenon-consensus-upgrade/blob/e59730ae0a59ae3c62cc815de264ca5cb67e3ddd/website/docs/specification/virtual-momentum-projection.md#L102-L140)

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
