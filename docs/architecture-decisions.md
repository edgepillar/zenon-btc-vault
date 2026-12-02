# Vault architecture decisions

Status is proposed. The current Bitcoin path is the fixed-recipient Taproot
regtest fixture and the staged release runner at `f5b714d`.
[Bitcoin Core run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46225117638)

The native capture matched a registered Taproot target to a pending Zeno
proposal and verified its contract state paths in the proposed transition.
The independent archive replay checked the exact proposal journal and
authorization commitment for the 1,000,000-satoshi Bitcoin target.
[Verified Taproot capture](../research/zeno-validity-devnet/README.md#verified-taproot-capture) ·
[Archive replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46228304336)

## Fixed-recipient vault

Use a two-party conditional payment vault for the first release experiment.
The depositor and recipient use a Taproot MuSig2 key path for an exact payout.
The depositor has a CSV refund leaf. A relayer can pay for confirmation using
the transaction's P2A output and its own coin. The 32-byte adaptor integration
remains pending an audit that covers the selected version's adaptor signing
and MuSig2 nonce lifecycle. The current staged fixture uses a complete
transaction signature and an explicit release gate.
[Bitcoin policy and tests](withdrawal-policy.md#taproot-regtest-profile)

A multi-user peg would additionally require backed issuance, burn accounting,
recipient selection, operator incentives and reconciliation after a refund
or reorganization. Those requirements need a separate design decision.

## Settlement and release statements

**Proof A** proves the Zeno execution transition admitted by Settlement.
The retained profile uses Ziren and a Groth16 wrapper. Its proof is available
before the batch becomes withdrawal-eligible.
[Proof-bearing Settlement experiment](../research/zeno-validity-devnet/README.md)

**Proof B** expresses a later release condition as a BN254 Groth16 statement
using `gnark`. The future checkpoint and Merkle paths are witness inputs.
The public instance is fixed at registration and commits to the source
network, domain, contract, checkpoint policy and Bitcoin release. The
Sprint B relation verifies the following conditions.

1. A quorum of distinct authorities from a roster fixed by the test policy
   signs the same source genesis, checkpoint height, hash and state root.
   The prototype uses two distinct BN254 Edwards/MiMC test signatures from
   a three-key roster fixed in the circuit. The public test keys model a
   portable authority policy. Native Zenon finality requires a separate
   authority and canonical branch proof.
2. The checkpoint root authenticates the Settlement batch entry at the
   canonical key for the selected domain and batch. The entry is eligible
   at the signed height and has the expected status. Its post-state root
   supplies the contract state proof root.
3. The batch post-state root authenticates the contract's module hash,
   immutable policy and slot `0x01`. The slot equals the authorization
   commitment to the canonical Bitcoin target.
4. A single versioned digest binds that target and the SHA-256 digest of the
   signed payout bytes. Bitcoin Core checks the registered transaction and
   its spend policy in the fixture. A later adaptor profile can commit to
   its adaptor point under a distinct release policy.

[Existing release statement](praxis-release-statement.md) ·
[Settlement and contract witness verification](../vault_evidence/regtest_release.py) ·
[Sprint B statement and evidence](../research/authorization-proof/README.md#sprint-b-release-proof)

### Constraint and runner budget

The retained authorization-only proof ran at 663,415 constraints and about
1.58 GiB peak resident memory for compile, setup, prove and verification
controls. It uses a 100-byte P2WPKH Bitcoin target. The staged Taproot target
is 112 bytes. An archived native receipt verifies the Settlement batch and
the three contract leaves with 13, 3, 3 and 2 nonzero siblings respectively.
For these membership paths the verifier still walks 256 levels per path.
The sibling counts describe the compressed witness representation.
[Authorization benchmark](../research/authorization-proof/README.md#recorded-run) ·
[State proof verifier](../vault_evidence/proofs.py)

The pinned gnark Keccak-f implementation documents 94,160 Groth16
constraints per permutation. Each 64-byte parent preimage uses one
permutation with SHA3-256. A direct unshared layout therefore budgets about
24.1 million permutation constraints per path and 96.4 million for four
paths. These figures are estimates from the upstream primitive, before leaf
hashing, signatures and serialization. Peak RAM and proving time require a
benchmark on the selected runner.
[gnark v0.16.5 Keccak-f](https://github.com/Consensys-Incorporated/gnark/blob/v0.16.5/std/permutation/keccakf/keccakf.go#L8-L10)

The Batch 4 Settlement path at Momentum 149 was measured in BN254 Groth16.
The monolithic circuit hit a 12 GiB cgroup limit while compiling. The split
layout verified the leaf and all 256 levels in 17 proofs, with 467.63 seconds
of elapsed time and 3.50 GiB peak RSS including both setups.
[Direct compile attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46259926221/job/141337053521) ·
[Complete split path](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46259926221/job/141337053339)

The prototype gives each 16-level segment its own proof. The aggregate
circuit checks each segment proof, its bits of the canonical path and
its linkage to adjacent segments. The outer BN254 circuit checks the
aggregate proof and reconstructs the path keys, leaves and roots from
the release witness. This keeps the full SHA3 path and eligibility checks
under one public instance. The prototype uses ephemeral circuit-specific
setup. A portable protocol would need a trusted key distribution policy
and evidence for the exact verifier and proof format used by the release
mechanism.

The archived and Taproot runs each verified a 196-byte BN254 proof with one
gnark commitment. Peak RSS was at most 12.48 GiB across the two runs. The
proving stages took 666.85 and 850.86 seconds. Use these measurements when
budgeting the release window and keep the commitment verification in any
candidate witness encryption encoding.
[Complete release measurement](../research/authorization-proof/README.md#hosted-release-measurements)

## Contract evolution

The current experiment stores one commitment under a single immutable
authorizer. The captured validity fixture demonstrates three calls against
that module, including refused operations. A later contract can key
authorization by a unique registered vault and bind asset, amount and
release conditions explicitly. Define who may register or consume an
authorization and how final Bitcoin payout or refund resolves the
obligation before adding asset-backed issuance. Bind the new contract and
protocol version in the instance when qualifying that profile.
[Authorizer contract](../research/zeno-contract-authorization/contract/src/lib.rs) ·
[Validity proposal](../research/zeno-validity-statement/proposal.go)

## Praxis and BABE qualification

Evaluate both against the exact Proof B public instance, proof format and
verifying key. Keep the registration and release decision independent of
the mechanism used to deliver or verify the proof.

The retained Proof B uses gnark's default RFC 9380 commitment hash and
one Pedersen verification check. The pinned Solidity exporter documents
raw SHA-256 for its one-commitment verifier, so that route needs a
separately qualified proof profile. A Praxis encoding for the retained
proofs must include the existing commitment transcript and check. The
public Lean formalization assumes a relation in its required shape.
[Pinned gnark verifier and exporter](https://github.com/Consensys-Incorporated/gnark/blob/6c651a19662077489e8ac7a4b356d05a45a2ca46/backend/groth16/bn254/verify.go) ·
[Praxis formalization](https://github.com/psivesely/praxis-lean/tree/60d3defeebd77caa0e57babe97991e672b948bb6#assumptions)

The retained Taproot certificate passed both the Groth16 pairing equation
and the Pedersen proof-of-knowledge check in a separate host test. The
Groth16 input point combines two instance scalars, a third scalar derived
from the uncompressed commitment with RFC 9380 hash-to-field, and the
commitment point itself. The test rejected a changed instance, a changed
proof of knowledge and a raw SHA-256 transcript. The pinned Babylon
`g16` gadget takes standard Groth16 proof points and public inputs.
Adapting it to this certificate requires encoding the commitment-derived
scalar, the commitment point contribution and the Pedersen check.
[Hosted relation test](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46280029108/job/141399873745) ·
[Pinned Babylon verifier gadget](https://github.com/babylonlabs-io/g16/blob/0834f30d37c143b322de4f37505ef968d23c6b7c/g16ckt/src/gadgets/groth16.rs#L42-L99)

The BN254 verifier circuit also accepted the retained Proof B for the
actual Momentum 159 Settlement witness. It uses a fixed verifier key,
two public instance limbs and the decoded proof as witness. It checks
the G1 and G2 subgroups, the RFC 9380 transcript, the Pedersen opening
and the Groth16 pairing. It compiled to 2,004,629 constraints. The hosted
test took 8.04 seconds including compilation and rejected a changed
instance and an altered proof of knowledge.
[Verifier circuit job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290005074/job/141431233659) ·
[Accepted Settlement proof](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46279518027/artifacts/15319949445)

### Boolean row measurement

The initial Boolean reduction fixes the retained key and the two instance
limbs. It substitutes 254 binary coordinates for each remaining wire and
evaluates all 2,004,629 rank-one rows on the packed assignment. The hosted
test evaluated 806,023,788 coordinates in 100,752,974 bytes, and a changed
instance or mutated proof bit failed an equation. The reduction and
controls took 1.66 seconds within the verifier test.
[Boolean row measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46290977368/job/141434286105)

With one product per row, Praxis Definition 4.6 uses size-two cosets
and needs 810,033,048 evaluation points for this layout. The paper's FFT
path would require order 2^30. The BN254 scalar field supports power-of-two
subgroups up to order 2^28. This rules out that FFT layout for the direct
reduction. The paper also defines a construction with arbitrary admissible
points. It has a distinct cost.
[Praxis v1, Section 4.4](https://arxiv.org/pdf/2611.28552v1#page=26)

The emulated field and lookup gadgets depend on one challenge supplied by
gnark's Groth16 backend for a commitment to 1,463,666 private wires. The
row reduction represents that challenge as an assignment wire. A standalone
release predicate must constrain the challenge and its binding to committed
values, or use arithmetic with direct checks. The measurement rejects this
constraint system for standalone use. Encryption and decryption remain open.
[Pinned emulated field checks](https://github.com/Consensys-Incorporated/gnark/blob/6c651a19662077489e8ac7a4b356d05a45a2ca46/std/math/emulated/field_mul.go#L369-L417) ·
[Pinned lookup checks](https://github.com/Consensys-Incorporated/gnark/blob/6c651a19662077489e8ac7a4b356d05a45a2ca46/std/internal/logderivarg/logderivarg.go#L103-L116) ·
[Commitment count and rejection job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46291271884/job/141435202704)

### Direct BN254 arithmetic

The direct multiplication circuit checks the canonical encoding of its
operands and seven bounded integer equations for the product, quotient and
carries. To prove a canonical encoding, four bounded limb equations add
the element to a nonnegative Boolean slack and obtain `p - 1`. The
multiplication used 2,252 rank-one constraints and zero backend
commitments. The hosted test used two coordinates of the retained Proof B
and refused a changed product and a noncanonical representative.
[Direct arithmetic qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46293928062/job/141443510621)

The direct finite G1 circuit applied this arithmetic to all four G1
points of the retained Proof B. It used 4,691 rank-one constraints per
point and zero backend commitments after sharing checks on repeated
limbs. It accepted base-field wraparound and rejected off-curve,
noncanonical and infinity encodings.
[Finite G1 qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46293928062/job/141443510621)

The finite G2 circuit checks the affine twist equation and the short-vector
subgroup identity from the pinned gnark verifier. It accepted the retained
proof's G2 point with 2,541,399 rank-one constraints and zero backend
commitments. An on-curve point outside the subgroup failed one of the
final subgroup equalities. The circuit also refused off-curve and infinity
encodings.
[Pinned subgroup identity](https://github.com/Consensys-Incorporated/gnark/blob/6c651a19662077489e8ac7a4b356d05a45a2ca46/std/algebra/emulated/sw_bn254/pairing.go#L461-L487) ·
[G2 qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46293928062/job/141443510621)

The direct G2 row measurement retains the existing one-bit wires and
derives further bit widths by evaluating every Boolean input to selected
small rows. With all original equations present, the retained assignment
uses 13,028,944 bits and requires 18,111,744 Praxis evaluation points. The
Boolean slack equations reduced the measured assignment from 229,403,232
bits. The required FFT domain has order 2^25.
[Original G2 measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46293419432/job/141441915948) ·
[G2 measurement with Boolean slack](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46293928062/job/141443510621)

Direct multiplication in the degree-twelve extension field used 219,692
constraints and zero backend commitments on the retained proof's two
Pedersen Miller-loop values. The native implementation supplied those
values and checked their combined pairing. The direct circuit checked
their product and refused a changed coefficient.
[Target-field qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46293928062/job/141443510621)

The fixed-key Pedersen trace checks the affine normalization for the two
retained G1 points and all 66 linked Miller transitions. The verifying key
supplies the line coefficients used at each transition. Each transition
uses 592,861 rank-one constraints, and normalization uses 17,374. The
trace ends at the pinned native fixed-G2 loop value. The hosted test also
refused a changed inverse and a changed terminal accumulator.
[Pedersen Miller trace](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46295800944/job/141449372133)

The retained Pedersen trace also checks the final pairing condition by
proving that its nonzero Miller value is an `r`-th power in `Fp12*`. The
image of taking an `r`-th power in this cyclic group is the kernel of
exponentiation by `(p^12 - 1)/r`. The direct check computes the `p-r`
power in 127 linked transitions and uses the `p`-power Frobenius map in
one final equality. It refused a zero root and a changed terminal value.
[Frobenius residue qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46297900564)

The variable G2 trace starts at the retained proof's `B` point and checks
the line coefficients at 44 doublings, 21 double-and-add steps and the
final Frobenius transition. All 88 derived lines agree with the pinned
native line table. The direct G1 trace links 510 scalar steps and four
additions to the fixed key, the instance and the commitment challenge.
The resulting public-input point matches the one consumed in the
four-pair Groth16 equation. The pairing product and residue then pass
linked field-transition checks. The hosted tests refused a changed line,
instance scalar and accumulator.
[Variable G2 line qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46296903861/job/141452842746) ·
[Direct Groth16 trace](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46297497658/job/141454678847)

The direct commitment transcript ties the canonical finite G1 encoding
to the RFC 9380 SHA-256 expansion and reduction used by the retained key.
It used 134,135 constraints and zero backend commitments. It accepted the
native challenge for the retained point and refused a changed commitment
and a raw SHA-256 challenge. The retained key selects a transcript with
zero committed public scalars.
[RFC 9380 expansion](https://www.rfc-editor.org/rfc/rfc9380.html#section-5.3.1) ·
[Transcript qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46295319836/job/141447866310)

### Rank-one QAP construction

The polynomial prototype pads the size-two row cosets with zero
equations until their points form a subgroup. Unused Boolean coordinates
fill the full FFT domain and take zero in the selected witness. For the
retained proof's finite G1 membership circuit, 29,440 Boolean coordinates
gave a padded domain of 65,536 points. The test interpolated both factors
and the allowed remainder, checked the key-copy and other-copy quotient
identities, and rejected a changed witness bit. This run exercises the
polynomial construction for the G1 component.
[Praxis v1, Section 4.4](https://arxiv.org/pdf/2611.28552v1#page=26) ·
[Finite G1 QAP job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46293928062/job/141443510621)

The same construction passed for the retained target-field multiplication.
It used 1,028,620 input coordinates and a padded FFT domain of 2,097,152
points. Both polynomial identities held, and a changed witness bit was
rejected.
[Target-field QAP job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46294181963/job/141444297090)

The retained G2 subgroup circuit also passed on its full padded domain of
33,554,432 points. That run computed the product modulo
`X^D + 1` over a shifted domain of size `D`. On the original domain the
product is `Z0*R + L_rho`. The two reductions give the key quotient and
thus the other quotient. This uses two additional length-`D` field vectors
for the product transform. The hosted process took 41.88 seconds and
peaked at 6.51 GiB RSS across the G2 checks and interpolation.
[Full-size G2 QAP measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46294679638/job/141445852749)

Statement-side factor evaluation streams `A_i(t)` and `B_i(t)` from the
fixed relation using batches of Lagrange weights. The evaluation uses the
public instance, constraint coefficients and evaluation point. For the
retained G2 witness, the streamed factors combined under the witness bits
matched independent evaluation of the interpolated witness polynomials.
The G2 measurement with factor checks took 55.27 seconds and peaked at
7.31 GiB RSS.
[Streamed factor qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46294923470/job/141446616977)

In the compact layout, Praxis's Booleanity points enforce the bit wires
directly. Removing their explicit rank-one checks reduced the retained
G2 row count from 2,541,399 to 71,997 with its 13,028,944 witness bits
preserved. The padded domain fell to 16,777,216 points, and the hosted
G2 process used 44.24 seconds and 3.57 GiB peak RSS. The quotient and
streamed factor checks passed on that layout.
[Compact G2 qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46297687272/job/141455277135)

The next reduction substitutes linear expressions for field words already
defined by Boolean coordinates. It drops each selected defining equality
and reuses its bits wherever the word appeared. The retained G2 system
then has 47,541 rows and 6,817,120 witness bits. Its padded FFT domain has
8,388,608 points. Both quotient identities and the streamed factors passed
in 34.32 seconds at 2.22 GiB peak RSS for the G2 process. The compact
layouts also passed for G1 on 32,768 points and target-field multiplication
on 1,048,576 points.
[Packed-word qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46298156795/job/141456760463)

### Shared witness and complete verifier dimensions

The linked verifier assigns one BN254 field wire to each value consumed
by multiple circuits. The proof commitment is shared by the transcript,
the G1 input combination and the Pedersen check. The proof's G2 point is
shared by the subgroup check and line generation. Each variable line,
Miller accumulator and residue input feeds its corresponding consumer.

The hosted run at `ef3bef089258746bf77df75547639c0a5558e3b7` solved 976
stages for the retained Momentum 159 Proof B using those bindings. The
237,839,480 rank-one constraints use 25,916 input field wires across
the stages and 234,868,305 internal field wires. The test refused changed
instance, challenge, variable Miller line and terminal accumulator values.
[Linked verifier qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46299884780/job/141462127022)

The compact dimension pass retains the shared input coordinates and
substitutes selected internal packed words. It gives 4,480,583 rows and
619,210,079 Boolean witness coordinates for the same statement. The row
cosets occupy 16,777,216 points, so the polynomial layout needs at least
635,987,297 points and rounds up to 2^30.
[Baseline Boolean dimensions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46299884780/job/141462127022)

The fixed loop schedule omits identity lines and multiplications at zero
exponent bits. At `8fa1d06434da5ae4a205c5f5fbf6036bffe94796` the same linked
proof passed with 184,548,156 rank-one constraints. The compact layout
uses 3,484,613 rows and 481,714,091 Boolean coordinates. Its 490,102,701
required points round up to 2^29.
[Fixed schedule qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46300378510/job/141463675322) ·
[Praxis evaluation points](https://arxiv.org/pdf/2611.28552v1#page=26)

The instance and key now supply a fixed G1 contribution, and the
commitment challenge uses 64 four-bit windows with tables derived from
the key. The `e(-alpha, beta)` term contributes one fixed Miller value.
The linked check recomputes the initial G1 point from the supplied
instance. Its controls rejected a changed instance, challenge digit and
combined Miller product. This brought the measured Boolean coordinates
to 379,205,781. The subsequent 65-step Frobenius residue check brought
that count to 305,321,009.
[Fixed-input qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46301590241/job/141467494402) ·
[65-step residue qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46301842377/job/141468281307)

The next trace shares the inverse-root exponentiation with each Miller
loop. The fixed signed loop digits select the inverse or its constrained
reciprocal. The terminal constraint places the corrected Miller value in
`Fp6*`. For BN254, `r` divides the Frobenius exponent and is coprime to
`p^6-1`, so the correction preserves the r-th power condition. The tests
refused a changed reciprocal, a changed correction and a zero accumulator.
At `acc17a19cca8c3826b4056c2446bd3a53ddf6466` the linked proof passed in
274 stages with 87,213,161 rank-one constraints. The compact dimensions
are 1,710,244 rows and 241,531,021 Boolean coordinates. The 245,725,327
required points round up to 2^28, the largest radix-two subgroup in the
BN254 scalar field.
[Merged Miller and residue qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46302235338/job/141469524789) ·
[On Proving Pairings](https://eprint.iacr.org/2024/640)

The quotient implementation uses a coset shifted by the field's
multiplicative generator `g`. Its product reduction is modulo
`X^D - g^D`. Subtracting the original domain's reduction and dividing by
`g^D - 1` gives the key quotient. Both transforms use domains of size
`D`. The hosted job checked the disjoint coset at `D = 2^28` without
allocating its coefficient vectors and exercised the quotient identities
on the G1, target-field multiplication and G2 components. The G2 process
took 30.53 seconds at 2,026,916 KiB peak RSS. One coefficient vector on the
full verifier domain would occupy 8 GiB. The dense polynomial prototype
is bounded at 2^25 points.
[Coset and component qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46302507711/job/141470384846)

The linked program at `c6cecd12317fa269ff9da451a79d6f1890381411` packed
the Momentum 159 assignment into a single 30,191,378-byte Boolean witness.
Its first 2,485,650 bits represent shared field wires. The remaining bits
encode each block's internal words in order. The checker reconstructs
each block from those bits and the fixed instance and checks all 1,710,244
retained equations independently of the solver. The controls refused a
changed shared bit, internal bit, public instance and truncated witness.
Packing took 9.597 seconds and equation checking took 6.561 seconds in
the recorded Linux run.
[Complete packed witness qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46303467032/job/141473412502)

The signed Taproot Proof B from Momentum 158 passed the same packed row
checks under its own key and instance. At
`02eea376a8f637aeb226d759f90fa7d61cc33fe2`, the test streamed all
264,241,151 factor coordinates, including the constant and padded
coordinates, at the test point `t = 5`. Combining the factors under the
packed witness matched direct evaluation of both witness factors. The
direct path also computed the row remainder and both quotient values at
that point. A small linked test compared all five values with dense
interpolation. For the complete Taproot relation, direct evaluation took
34.698 seconds and factor streaming took 48.632 seconds. The entire
Linux test process used 3,091,300 KiB peak RSS.
[Signed Taproot point evaluation](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46304202579/job/141475725816)

At `455e8854edac0eb7e387f4daf6700296fb2de70a`, the Taproot witness also
produced the complete remainder and factor-difference polynomials on the
4,194,304-point row subgroup. Both matched their direct evaluations at
the test point. The difference polynomial gives `A - B` from the row
subgroup and the distinguished point, so the quotient construction can
reuse a single full-domain factor vector. Interpolating the two row
polynomials took 7.534 seconds. The `release-qap` workflow mode exercises
the full-size quotient under a bounded runtime.
[Full row polynomial qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46304702971/job/141477279051)

At `e27b23f119e4c52523f1af57af087f6d7dc5ee0b`, the signed Taproot relation
produced the key quotient in one 268,435,456-element coefficient vector.
Each coset shard combines evaluations of the row polynomials with the
full-domain vector for `B`. The shift permits an in-place inverse FFT
of the product reduction. The full key quotient and its affine
transformation for the other quotient matched the direct evaluations at
`t = 5`. Interpolation took 216.835 seconds, and the entire Linux test
process peaked at 11,550,764 KiB RSS. Ciphertext generation and decryption
remain open.
[Full quotient qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46305021851/job/141478279372)

At `00a22ef8c593860d99434aab7aea82f9c072297f`, the same Taproot relation
substituted internal product wires whose consumers stayed quadratic. The
shared and fixed input bindings carried forward. Each substituted wire
removed a 254-bit field word and its defining row. Larger row cosets can
absorb more substitutions but reserve more points for each retained row.

| Points per row coset | Substituted wires | Retained rows | Witness bits | Full QAP points |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 390,500 | 1,319,744 | 142,344,021 | 268,435,456 |
| 8 | 522,688 | 1,187,556 | 108,768,269 | 134,217,728 |
| 16 | 527,888 | 1,182,356 | 107,447,469 | 268,435,456 |

The 16-point layout packed a 13,430,934-byte witness and checked all
1,182,356 rows directly. Flipping a shared transcript bit failed the
row checks. The 8-point layout halved the full QAP domain and needs an
estimated 2.13 TiB of coordinate-dependent factors at the paper's leg
counts, before padding and auxiliary records.
[Product substitution measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46306096871/job/141481649784)

The full `release-qap` check at `670517ec9227f0726c425c5a90e18af6058f42a2`
streamed all 117,440,511 factors of the 8-point layout. The combined
factors, remainder and both quotients matched the independent packed
witness evaluations at `t = 5`. Interpolating the complete 134,217,728-slot
key quotient took 127.862 seconds. The rank-one control in the same job
took 222.042 seconds for 268,435,456 coefficient slots. The full test process,
including both layouts, peaked at 11,549,752 KiB RSS.
[Full substituted QAP qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46307930598/job/141487469431)

At `4b9b42de65236aa996b4dc1565c4e49b8ec7944d`, the base-field product
checks use congruences modulo the BN254 scalar modulus and `2^256`.
The integer product and its proposed quotient and remainder have a
difference below `2^508` in magnitude, so divisibility by both coprime
moduli forces equality. Two signed carries check the low columns in
pairs. Both retained release proof profiles passed. The rank-one layout
had 1,417,316 rows and 191,494,797 witness bits. With substitutions, the
8-point layout had 1,088,945 rows and 108,088,563 bits. The 16-point
layout checked 1,051,348 rows with 98,538,925 bits and rejected a changed
shared transcript bit. Both substituted layouts now fit a `2^27` domain.
[Signed Taproot qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46308179568/job/141488258360) ·
[Archived P2WPKH qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46308179568/job/141488258641)

At `2108a78abbca510ed9e571c8113ce12a902b4dab`, dense and sparse tower
products use one modular reduction per output coefficient. The base-field
checks use a multiple of `p^2` to shift signed product sums nonnegative.
The quotient and carries are constrained by an exact low-column equality
modulo `2^256` or `2^320` and by a congruence in the scalar field. Both
retained proof profiles passed, including the changed product and shared
transcript controls. The following signed Taproot substitutions fit a
`2^27` domain.

| Points per row coset | Retained rows | Witness bits |
| ---: | ---: | ---: |
| 64 | 376,574 | 65,027,289 |
| 128 | 265,502 | 36,815,001 |
| 256 | 250,466 | 32,995,857 |

The 256-point packed witness passed all retained rows. It takes 4,124,483
bytes. The unsubstituted witness had 286,706,297 bits and required an FFT
domain above the scalar field's radix-two limit. The hosted proof relation
test process peaked at 2,736,892 KiB RSS.
[Fused product qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46309791798/job/141493355861) ·
[Archived P2WPKH qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46309791798/job/141493355585)

At `418f01d6df89f60d9e9c70b44aebb88fddb86877`, the full QAP check used
the 256-point layout. The quotient calculation reuses the row polynomial
vectors across shifted subgroups and batches inversions in groups of at
most 4,096. All 67,108,863 factors and the two quotient evaluations
agreed at `t = 5`. Interpolating the full 134,217,728-slot key quotient
took 137.121 seconds. The hosted process peaked at 11,465,012 KiB RSS.
[Full fused QAP qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46310247230/job/141494777652)

At `709653ae30dfe3f8920240ca11fde3818bb16447`, each linked input with a
verified short binary decomposition uses its narrowest width. Blocks read
their decomposition digits directly from the shared input or fixed
constant. This reduced the shared layout from 2,485,650 to 624,846 bits.
The 256-point witness checked 229,194 rows with 29,784,277 bits. The
controls rejected a changed shared bit and an input outside the shortest
of two linked widths.
[Shared input bit qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46310598143/job/141495881441)

At `03ee02b81f74f99d18b06c12e0237e1976c52feb`, accumulator squares
share paired tower products and each G1 scalar window shares one set of
selection weights across its coordinates. The 128-point layout now
fits `2^26` evaluation points with 31,090,221 witness bits and 234,718
rows. The 256-point layout uses 30,044,757 bits and `2^27` points.
[Signed Taproot row measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46310903973/job/141496821959)

At `facc83346a4943a797981e54e33a2e13f38e752f`, the 128-point layout
passed the complete QAP evaluation and key quotient check at `t = 5`.
Interpolating all 67,108,864 coefficient slots took 61.189 seconds.
The job also checked the unsubstituted `2^28` domain and measured
11,549,028 KiB peak RSS for the combined proof relation process.
[128-point QAP qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46311254241/job/141497927161)

At `02fba43cf9711204d0d5b4c15c63de95dd02360c`, the fixed G1 table is
compiled into the circuit as constants and excluded from the witness
schema. The 128-point layout passed with 29,009,453 bits, 226,526 rows
and a `2^26` domain. The 256-point layout used 27,963,989 bits and
222,410 rows. The signed Taproot proof relation process used 2,728,940 KiB
peak RSS, and the archived P2WPKH profile also passed.
[Fixed G1 table qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46311766358)

At `3c3ddcbb59a1395806e67682ae43f2c2b5097d27`, SHA-256 parity and
majority use two bits of a bounded sum. The RFC 9380 transcript decreased
from 11,984,919 to 116,669 private witness bits. Both retained proofs
passed. The signed Taproot 128-point layout used 17,141,203 bits and
220,457 rows. Interpolation took 67.658 seconds for the 67,108,864-slot
key quotient, with both quotient evaluations agreeing at `t = 5`.
[SHA-256 and full QAP qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46312547044/job/141502019851)

At `4640435a5bcbdf18a86bb20b747f1a0063c9e243`, base-field canonicality
uses four Boolean selectors and a 64-bit bound on one selected prefix
gap. The controls checked a canonical and a noncanonical operand at
each limb and rejected a noncanonical product. Both retained proof
profiles passed. The 256-point signed Taproot layout checked 173,489
rows with 12,046,225 bits. The 128-point layout fits a `2^26` domain
with 13,091,689 bits and 177,605 rows. The full relation's signed test
process took 121.27 seconds and peaked at 2,751,148 KiB RSS.
[Selected limb qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46312932231)

The full QAP run selected the 128-point layout at the same revision.
It interpolated 67,108,864 key quotient coefficient slots in 59.432
seconds. Both quotient evaluations agreed at `t = 5`. The test process
also checked the original `2^28` domain and peaked at 11,549,468 KiB RSS.
[Full selected limb qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46313235429/job/141504178135)

At `615bc49c6e9d0cbd0f54ee98440bdcdf9befb6a3`, the QAP omits unused
Booleanity points while preserving the row subgroup. The omitted roots
form cosets with binomial vanishing factors. The implementation removes
these factors from the weighted witness polynomial and uses the selected
domain to compute the quotient. The signed Taproot run streamed 13,091,690
factor coordinates and checked 46,646,123 quotient coefficient slots at
`t = 5`. The row remainder agreed with the padded construction. The
ambient FFT still uses `2^26` points. The unpadded interpolation took
168.941 seconds. A small fixture matched independent interpolation at
`t = 5` and `t = 7`. The archived P2WPKH run also passed its controls.
[Signed unpadded QAP](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46314346354/job/141507680765) ·
[Archived proof controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46314346354/job/141507680518)

### Published parameter profiles

| | Praxis v1 | BABE |
| --- | --- | --- |
| Cost reported by authors | 7.88 GiB ciphertext at the paper's 100-bit parameters. The paper counts about 20 billion base-field multiplications to encrypt and 8.6 billion for average decryption. | The January 2026 paper reports 22.16 MiB for one honest-setup artifact. The interactive cut-and-choose profile adds multiple instances and has a separate setup cost. |
| Trust and availability | Honest Groth16 setup and availability of the registered ciphertext. The estimate uses the paper's Boolean encoding of an SP1 verification key. | Setup and dispute roles depend on interactive participants and timely challenge. Babylon's public testnet documents a 108-block timer on one disprove branch. |
| Vault benchmark | Measure exact key encoding, ciphertext bytes, transfer speed and tail decryption latency. A 7.88 GiB ciphertext takes about 11 minutes at a sustained 100 Mbit/s before overhead. | Measure the total retained bytes and interactive setup for the selected cut-and-choose parameters. Include challenge and monitoring latency separately from off-chain decoding. |

[Praxis v1, Sections 6.1 and 6.3](https://arxiv.org/pdf/2611.28552v1) ·
[BABE preprint](https://eprint.iacr.org/2026/065) ·
[January 2026 BABE evaluation](https://docs.babylonlabs.io/papers/BABE_Research_Paper_Jan_2026.pdf) ·
[Babylon protocol architecture](https://docs.babylonlabs.io/trustless-bitcoin-vault/technical-details/protocol-architecture/)

The paper's 192 left and 12 right legs give 385 G1 and 144 G2 elements
per coordinate in the coordinate-dependent part of Proposition 5.7.
At 32 bytes per G1 element and 64 per G2 element, each coordinate takes
21,536 bytes. The original rank-one layout projected 5,201,612,089,792
bytes for 241,531,021 witness bits and the constant coordinate. At
`03ee02b81f74f99d18b06c12e0237e1976c52feb`, the 128-point layout projects
669,559,020,992 bytes before Boolean padding and 722,628,226,016 bytes
with the padded coordinates of the full FFT domain. These estimates
cover the coordinate-dependent factors at the paper's leg counts.
The unpadded 128-point layout at `615bc49c6e9d0cbd0f54ee98440bdcdf9befb6a3`
projects 281,942,635,840 bytes at those counts.
Admissibility and security parameters for the linked relation remain open.
[Praxis v1, Proposition 5.7 and Table 4](https://arxiv.org/pdf/2611.28552v1#page=33)

For the measured linked relation, Praxis v1 also gives a necessary
bound on witness size. Theorem 5.9 (P5) requires `theta < 2^-(2*lambda+1)`.
In Lemma B.7, (I3) gives `Lambda_3 >= 144*sqrt(2)*pi*R_tr^3*N^(3/2)`,
with `R_tr >= 20` by (I2), and (I4) gives `Gamma_3 > 1`. Since
`sqrt(2) > 7/5` and `pi > 3`, their product exceeds `4,838,400*N^(3/2)`.
(I5) requires the same product to be below `theta*q`. At `lambda = 100`
the resulting necessary inequality is
`2^402 * 4,838,400^2 * N^3 < q^2`, with `q` the BN254 scalar modulus.

The exact integer cutoff is `N <= 1,255,991`. The 256-point layout with
the selected limb gap has 12,046,225 witness bits before padding and
exceeds that cutoff by a factor of 9.6. An encoding that meets this
necessary bound still needs to satisfy the remaining admissibility
conditions. The bound fixes a target for the next reduction of the
release relation.
[Praxis v1, Theorem 5.9](https://arxiv.org/pdf/2611.28552v1#page=34) ·
[Praxis v1, Lemma B.7](https://arxiv.org/pdf/2611.28552v1#page=53)

Run `46349824399` attempt 1 at `a18fb80e8305adbc50b591878078b51d3475b18e`
estimated two unstructured SIS reference problems with 4,928 scalar rows
and a norm bound of `2^269`. The degree-64 module instance expands to
5,990,464 scalar columns. The MATZOV cost model with the geometric series
assumption estimated `log2(rop)` at 83.608 with a 12,288-column cap and
83.459 with a 16,384-column cap. Both selected a reduction block size of
169. The candidate remains below the 100-bit research target in these
reference estimates. The structured Module-SIS instance requires its own
hardness assessment.
[Linux SIS reference job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46349824399/job/141620545155) ·
[Pinned estimator model](https://github.com/malb/lattice-estimator/blob/67e4e7d7f658b572128c22698a0fb6226e1e8358/docs/algorithms/sis-lattice.rst)

Run `46350266004` attempt 1 at `7a59b1d36007a415b9e7ec3dde2a996dea318c93`
reproduced the 77-row estimates and compared two larger row counts with
the same modulus, witness dimensions and norm bound. The numerical
checks passed for all three cases. The size estimates use a 35-byte
payload.

| Module rows | Scalar column caps | Reference `log2(rop)` | Projected ciphertext bytes |
| ---: | ---: | ---: | ---: |
| 77 | 12,288 and 16,384 | 83.608 and 83.459 | 285,993,340,779 |
| 103 | 16,384 and 24,576 | 111.524 and 110.565 | 327,412,356,075 |
| 127 | 20,480 and 32,768 | 138.737 and 138.733 | 368,830,353,771 |

The 103-row case is the smallest checked layout whose two reference
estimates exceed 100. It raises the projected ciphertext size by 14.5
percent. The encoder benchmark applies to the 77-row layout. Concrete
Module-SIS hardness, reduction costs and full encryption and opening
remain open for the 103-row candidate.
[Same-run parameter comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46350266004/job/141621942277)

The 377-bit subgroup order of BW6-761 clears this necessary inequality
at `N = 13,091,689`. The Table 4 form count of 4,608 does not divide
the new `q - 1`, as required in Section 5.1. With `d_R = 64` and `k = 77`,
the form count is 4,992. The value `5^((q-1)/4992)` has order 4,992
in the new field. For 104 left and 24 right legs, the 96-byte compressed
point encodings would put the coordinate-dependent factors at
624,630,713,280 bytes if the witness count stayed the same. A BW6-761
instantiation still needs a field-specific release relation and its own
admissibility and Module-SIS hardness analysis.
[BW6-761 group order](https://eprint.iacr.org/2020/351.pdf) ·
[Praxis v1, Section 5.1](https://arxiv.org/pdf/2611.28552v1#page=27) ·
[BW6-761 point encodings](https://github.com/Consensys-Incorporated/gnark-crypto/blob/v0.22.0/ecc/bw6-761/marshal.go)

At `4ce372a33f4480fdbc214d497acdfa4931be54d9`, both retained BN254 Proof B
profiles satisfied the full linked verifier over the BW6-761 scalar field.
The verifier uses the original public input binding and includes the
RFC 9380 transcript and the Pedersen proof-of-knowledge check. Reduction
of the 48-byte transcript value to the BN254 scalar field uses two
coprime congruences with a bounded quotient and a canonical remainder.
The 274 blocks span 85 templates and 13,530,945 R1CS equations without
backend commitments. Both profiles refused altered instances, altered
challenges, noncanonical challenges, and changed Pedersen traces.
[Signed Taproot wider-field verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46316569740/job/141514697075) ·
[Archive wider-field verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46316569740/job/141514697391)

A low-column congruence modulo `2^192` and the wider circuit field
replace two carry checks for bounded BN254 products. At
`fdf73193efdef0a0fd7e804f9370833feb31198d`, this layout uses
11,665,251 equations and 253,850,012 Boolean witness bits. Replacing
499,817 internal field words with their defining products reduces it
to 11,165,434 equations and 65,419,003 bits at a 128-point coset.
Both saved Proof B profiles satisfy the packed equations. The test
rejects a changed instance, a changed transcript challenge and a
truncated witness.
[Signed Taproot packed wider-field verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46317820769/job/141518698561) ·
[Archive packed wider-field verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46317820769/job/141518698829)

At `ddf2a5e5df6a2450b09e11c1219dfb0f9715ed64`, private words defined by
linear forms of existing coordinates are reconstructed during verification.
Single-bit coordinates enforce the original Boolean equations by construction.
The two retained Proof B profiles now use 164,498 equations and 21,711,508
bits after product substitution. The packed witness is 2,713,939 bytes.
Both profiles again refuse the changed instance, changed transcript
challenge and truncated witness.
[Signed Taproot reduced layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318831889/job/141521946030) ·
[Archive reduced layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318831889/job/141521946263)

With the 128-point coset, the padded row subgroup has 33,554,432 points.
Keeping exactly one Booleanity point per bit gives 55,265,942 selected
points within a 67,108,864-point FFT domain. At 104 left and 24 right legs,
the coordinate-dependent ciphertext elements alone project to
1,035,899,517,408 bytes. This projection uses the 96-byte compressed point
encodings. Concrete Module-SIS security and measured witness encryption
and decryption remain open.
[Praxis v1, Definition 4.6 and Proposition 5.7](https://arxiv.org/pdf/2611.28552v1)

Run `46319793543` attempt 1 at `60c7b1f8a6dbcb6244cd6dea17bf33b2b3d4df16`
interpolated 55,265,941 key-quotient coefficients over BW6-761 in each
profile. The FFT result matched direct Lagrange evaluation at field
element 5. The tests also checked the required zero coefficients in the
row remainder and the quotient degree bound.

| Profile | Interpolation | Whole test peak RSS | SHA-256 of the coefficients |
| --- | ---: | ---: | --- |
| Archive P2WPKH | 247.555 s | 11,551,200 KiB | `60cb7e54a8b29f1727324261274729920fefe0f327bda088c44c6642fc43e747` |
| Signed Taproot | 251.200 s | 11,550,160 KiB | `afeb3642405ca70d1b9b7efd248c75092d46bed876efb47ca245cfcbb529102b` |

The digest covers the canonical field encodings in ascending coefficient
order. The workflow retains the digest and measurements in the job log.
[Signed Taproot wide QAP](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46319793543/job/141525005134) ·
[Archive wide QAP](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46319793543/job/141525004883)

The wide factor stream uses the selected public instance and verifying key to
evaluate 21,711,509 coordinate pairs. Its two passes retain one block's
private factors at a time. At `73471ee2a3857dc2060b32137531ebd1f707c846`,
summing the selected coordinates reproduced both witness factors at
field element 5. The archive P2WPKH run took 119.977 seconds and the
signed Taproot run took 167.374 seconds, including coefficient hashing.
The changed instance changed the constant coordinate and the tests
rejected an evaluation at 1.
[Signed Taproot factor stream](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46321320578/job/141529862919) ·
[Archive factor stream](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46321320578/job/141529863147)

The seeded matrix at `51e5460ab42ba6c2ba718ed9fb94f6c0badbb47f` works
over a ring of degree 64 with 77 rows and 339,243 witness columns plus
the constant column. Rejection sampling supplies its evaluations in
the ring's invertible FFT basis. The two retained profiles computed
all 4,992 coefficients of `z(w)`. They obtained a nonzero key weight
and exact divisibility for all three ties over the extension defined
by `T^4992 - 5`. The hosted fixture seed derives from the selected
instance. The signed Taproot form calculation took 91.482 seconds
and the archive P2WPKH calculation took 107.091 seconds.
[Signed Taproot weights](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46321970992/job/141531918874) ·
[Archive weights](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46321970992/job/141531919251) ·
[Praxis v1, Section 5.1](https://arxiv.org/pdf/2611.28552v1#page=27)

The public seed also generates the three form evaluations used by the
encryptor. At `ca91a6dd0d542b217e84024d0dcd74be6bcdf7cf`, the stream
visited all 21,711,509 coordinates. Summing the witness-selected values
matched direct polynomial evaluation at all three arguments in each
profile. The archive stream took 198.076 seconds and the signed Taproot
stream took 295.220 seconds.
[Signed Taproot form columns](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46322283303/job/141532933099) ·
[Archive form columns](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46322283303/job/141532932888)

At `83ac38b6b515bb6db20f968dd7a15f22b91dccf1`, both profiles compared
the coefficient representations of the key quotient, other-copy
quotient and row remainder with direct evaluation. The coefficient
counts are 55,265,941, 55,265,942 and 33,554,432 respectively. The
other-copy quotient streams from the key quotient and the distinguished
point using a single full-length coefficient vector. The key-quotient
digests matched the earlier runs.
[Signed Taproot decryption polynomials](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46322544897/job/141533796659) ·
[Archive decryption polynomials](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46322544897/job/141533796344)

Run `46322964477` attempt 1 at `df4619d31543bf7f45d30184f65d65b9bde822b9`
checked mask cancellation for all 7,488 cells of the 104-by-72 grid.
Each profile computed the sum directly from the left and right legs and
reproduced it with the three tie quotients and five cross polynomials.
The controls use field scalars for the retained proofs.
[Signed Taproot mask cancellation](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46322964477/job/141535126343) ·
[Archive mask cancellation](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46322964477/job/141535126661) ·
[Praxis v1, Appendix B, Equation 6](https://arxiv.org/pdf/2611.28552v1#page=47)

### Group ciphertext and public statement

At `b73aa9841da91c2cf18b62b797cf244cadcb89fd`, the prototype encoded
the Praxis factors as compressed BW6-761 G1 and G2 points. The reader
checks the point encodings, combines the pairing sums and recovers the
payload through a bounded signed search and AES-GCM authentication.
Run `46325496633` attempt 1 completed the entire sequence on a small
relation. The controls refused a wrong witness, a different context,
insufficient search budget and a modified encrypted payload.
[Group ciphertext qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46325496633) ·
[Praxis v1, Figures 9 and 10](https://arxiv.org/pdf/2611.28552v1#page=46)

On each retained Proof B profile, the same run wrote and read the first
16 coordinates at the full relation dimensions. Each prefix contained
7,952 group points in 764,139 bytes. At 104 left legs, 24 legs per right
family and the measured polynomial chunks, the complete ciphertext for
the fixture payload would occupy 1,036,821,135,147 bytes. Full-size
encryption, decryption and the concrete Module-SIS security analysis
remain open.
[Signed Taproot group prefix](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46325496633/job/141543202941) ·
[Archive group prefix](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46325496633/job/141543202655)

At `8d946f1de19ed5c3c9a88cd1b630c2d20950cb77`, the prototype built the
linked equations from the public instance and verifying key. For both
profiles in run `46326071132` attempt 1, the resulting statement digest
matched the independently assembled verifier and its retained witness
satisfied the public equations. The ciphertext authenticates that
digest and the caller's context. The small fixture also rejects a
different relation with identical stream dimensions and context.
[Signed Taproot public statement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46326071132/job/141545046614) ·
[Archive public statement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46326071132/job/141545046896)

Run `46326445115` attempt 1 at `ad576ae8b60f92039eeef33b59727b2e4fe08ba8`
selected the public registration and verifying key from the pending
devnet run `46318402491`. It bound the ciphertext prefix to the digest
of the registration record and read back the first 7,952 encoded
points. The job used a fixture message and required only the public
inputs available before Settlement submission.
[Pre-Settlement ciphertext job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46326445115/job/141546230123)

Run `46330270583` attempt 1 at `6719e8d8809573307f0c9d4523fee28b3e0cd867`
timed eight additional coordinate batches against the same public
registration. After the initial 16-coordinate prefix, it encoded
63,616 group points in 14.350 seconds across 128 coordinates. The sink
counted 6,107,136 bytes and retained the original checked prefix.
At that rate, the coordinate section alone would take approximately
28.2 days on that runner. The estimate assumes constant throughput
through the 21,711,509 coordinates. End-to-end timing also includes
setup, the remaining group elements, and storage I/O.
[Coordinate sampling job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46330270583/job/141558239762)

At `180d52cbe9ee0be26c501ee796e26fa9c2d24c08`, encryption builds a
table of generator multiples for every scalar byte position and reuses
it across G1 and G2 batches. Batch inversion converts the G2 results to
affine coordinates. The archived relation job compared both compressed
encodings for 4,476 scalars against gnark-crypto, including zero,
`q - 1` and each individual bit position. The outputs matched. Table
setup took 74 ms. The reference multiplication took 1,964 ms and the
fixed-base multiplication took 322 ms in that job. The lookup indexes
depend on the scalars. Qualification used isolated hosted runners.
[Group encoding and complete small-ciphertext controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46331155296/job/141561040184)

The same revision measured the same 128-coordinate sample shape
against the registered devnet instance and key. Its 63,616 points took
1.655 seconds, an 8.67-fold increase in point throughput across the
two hosted runs. With constant throughput at this rate, the full
coordinate section projects to 3.25 runner-days. The estimated size
for the 35-byte fixture is still 1,036,821,135,147 bytes.
[Fixed-base coordinate sampling job](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46331151944/job/141561030435)

The signed search at `3fc4135f36756fc54ef7fa66199fa3e2ffe4d10e` stores
64-bit fingerprints and one-based step indices in two slices. It retains
equal fingerprints across the probe sequence and checks each candidate
against the full BW6-761 target-group element. At 262,144 baby steps the
backing slices occupy 4,194,312 bytes. The former map needed at least
10,485,760 bytes for keys and indices. The hosted searches recovered the
negative offset in 909 and 914 ms, and the collision and complete
small-ciphertext controls passed.
[Signed search qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46332873869) ·
[Praxis v1, Section 5.2](https://arxiv.org/pdf/2611.28552v1#page=32)

At `3c791c04e919e03fd8990cf7fbb914f7d2e2987e`, the signed search distributed
giant intervals among workers sharing the same read-only table. The global
round limit and exact group-element check applied to both signs. Two searches
near the end of a 131,072-round budget took 2.319 seconds with one worker
and 0.995 seconds with four on amd64. They took 2.948 and 0.739 seconds
on arm64. Both jobs also refused an offset beyond the shared round budget.
[Linux amd64 search](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46353929046/job/141633505218) ·
[Linux arm64 search](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46353929108/job/141633504657)

At `f404f3e4a82ed1fe6648c6c2fd889ce2392c4c34`, decryption decodes
group points in bounded parallel windows. The coordinate reader checks
the canonical compressed encodings and preserves the point order.
The registered prefix's 7,952 points took 2.499 seconds with one Go
worker and 1.091 seconds with four in the same Linux job. The complete
small-ciphertext check exercised the auxiliary base windows and
refused a malformed point before returning that coordinate.
[Registered decode timing](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46333728485/job/141569180748) ·
[Complete ciphertext controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46333731623)

At `eea776f9b83647d2c2b149d63d183c57c5aaf5eb`, both retained
BN254 Proof B profiles verified inside a BLS12-377 Groth16 wrapper.
Each 292-byte wrapper proof verified under its own test key. The wrapper
refused a changed instance and a changed commitment opening. The
signed Taproot setup took 507.312 seconds and proving took 22.624
seconds. The archive setup took 704.110 seconds and proving took
33.689 seconds.
[Signed Taproot wrapper](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46331633132/job/141562584225) ·
[Archived wrapper](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46331633132/job/141562584482)

Both wrapper proofs satisfied a native BW6-761 verifier with 33,413 raw
rows and zero external commitments. After Booleanity and product
reduction it used 29,978 rows and 11,109,344 witness bits. With the same
Praxis parameters and 35-byte fixture, the size projection fell to
530,272,355,499 bytes. Each job encoded and reread the first 16
coordinates. The wrapper keys and proofs in these runs qualify the
retained cases. Pre-Settlement wrapper registration and a complete
ciphertext remain open.
[Native verifier and signed prefix](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46331633132/job/141562584225) ·
[Native verifier and archived prefix](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46331633132/job/141562584482)

At `b6f8f186474f232b9278f6df6045c1abf6255925`, the native verifier
precomputes the selected instance's key contribution and checks the
Groth16 pairing product through the pinned native pairing check. Both
retained profiles verified the Groth16 and Pedersen equations and
rejected the same wrapper proof against a different fixed
instance. The compiled circuit had 25,107 rows. The selected 128-point
coset retained 22,502 rows and 8,298,411 witness bits. The 35-byte
fixture projects to 396,132,588,459 bytes with the same Praxis parameters.
Both bounded 16-coordinate ciphertext checks passed.
[Fixed-instance signed Taproot wrapper](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46333368224/job/141568042620) ·
[Fixed-instance archived wrapper](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46333368224/job/141568042914)

Run `46335894357` attempt 1 at `2f3c77b420fba9be21e1ec7f5827c3d1a19d883b`
loaded the archived BN254 instance and key from the pending devnet
registration. It prepared and saved a new wrapper setup in 514.95 seconds
at 4,596,408 KiB peak RSS. The derived registration left the original
archive intact and selected the wrapper setup by SHA-256. The command
projected 396,132,588,459 bytes and refused the derived registration
when given the original registration digest. The hosted prefix test
matched the command's statement digest and read 7,952 group points.
Its additional 128 coordinates took 1.651 seconds to encode, which
projects to 29.7 hours for the full coordinate section at steady
throughput. The job retained a bounded prefix measurement.
[Registered wrapper qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46335894357/job/141576031626)

Run `46335894162` attempt 1 at the same revision used the saved
wrapper setup to produce a 292-byte proof from each retained BN254
Proof B. Both profiles checked the packed BW6-761 witness against the
selected statement and refused a different source key, a changed instance,
and a changed commitment opening. Each saved wrapper proving key occupied
1,359,559,687 bytes and its verifying key occupied 832 bytes. Proving
took 22.729 seconds for signed Taproot and 33.557 seconds for the
archived payout after reopening the prepared keys.
[Signed Taproot wrapper with saved setup](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46335894162/job/141576032049) ·
[Archived wrapper with saved setup](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46335894162/job/141576032368)

Run `46336573357` at `5b42d5726f51b6c78a4617a2008ffce938caf48f`
compared gnark linear expression compression thresholds on the native
verifier of a small BLS12-377 circuit with two public scalars and one
commitment. Eight configurations packed their valid witnesses and
refused a changed instance. The default threshold of 300 retained
8,298,411 witness bits and the 396,132,588,459-byte projection. The
smallest successful alternative projected to 481,138,713,003 bytes.
The threshold of 2 exited with a solver panic. The workflow records
the exit of each layout attempt separately.
[Linear compression comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46336573357/job/141578176186)

### Compact Groth16 and Pedersen pairing equations

The compact verifier combines the fixed instance contribution and the
fixed alpha–beta pairing in one Miller value at compilation. It evaluates
the remaining Groth16 and Pedersen line products separately. In the
BLS12-377 tower, the degree-12 generator satisfies `w^12 = -5`.
Multiplication evaluates the two degree-11 operands at all 24 roots of
unity, multiplies the evaluations, and recovers the result modulo
`X^12 + 5`. Each recovered coefficient has an equality constraint.
The Boolean reduction substitutes the intermediate evaluation products
in those linear equations, which reduces the number of retained field
words even as the raw rank-one row count grows.
[Polynomial arithmetic](../research/authorization-proof/cmd/release-proof/praxis_wrapper_polynomial.go)

The residue check projects each Miller value into the cyclotomic
subgroup of order `p^4 - p^2 + 1`. With curve seed `x`, the scalar
order `r` is the gcd of that order and `p - x`. The circuit checks a
nonzero cyclotomic witness `w` and enforces that its `(p - x)`-th power
equals the projected Miller value. The two pairing identities therefore
have independent residue witnesses. The verifier checks subgroup
membership for the proof and commitment points.
[Compact verifier](../research/authorization-proof/cmd/release-proof/praxis_compact_wrapper.go)

Run `46339251628` attempt 1 at `d4d12a565095646135b49739832e3ff98c42d292`
used one wrapper-shaped fixture across the three folded variants. Each
variant accepted the valid proof and refused a changed instance and
changed commitment opening.

| Verifier | Retained rows | Witness bits | 35-byte ciphertext projection |
| --- | ---: | ---: | ---: |
| Fixed-instance baseline | 22,502 | 8,298,411 | 396,132,588,459 bytes |
| Folded with native Miller arithmetic | 23,653 | 8,726,304 | 416,551,953,579 bytes |
| Polynomial Groth16 Miller loop | 18,708 | 6,862,039 | 327,587,872,011 bytes |
| Polynomial Groth16 and Pedersen Miller loops | 16,414 | 5,990,415 | 285,993,340,779 bytes |

Run `46339892497` attempt 1 at `5f3d57bcda0341149ad540da5cf783c6b3c564a9`
reproduced the compact dimensions from the registered implementation.
The field multiplication matched gnark-crypto. The residue control
agreed with final exponentiation on a valid product, a nonidentity
pairing and zero. Registration schema 3 binds this statement selection
before ciphertext generation.
[Pairing layout measurements](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46339251628/job/141586734302) ·
[Registered implementation controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46339892497/job/141588812261)

Run `46339892463` attempt 1 at the registered implementation revision
derived a schema 3 record from the archived pending devnet registration.
The planner used the public records and keys and selected
285,993,340,779 bytes for the 35-byte fixture. It refused the earlier
registration digest. The prefix test matched the planner's statement
digest and read 7,952 points. The additional 128 coordinates took 1.665
seconds to encode, which projects to 21.6 hours for the coordinate
section at steady throughput.
[Compact registered plan and prefix](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46339892463/job/141588812461)

Run `46342174054` attempt 1 at `b9777ef7e481c328d1b05fb0ff952c698443dd3b`
used signed 12-bit fixed-base windows. It encoded and read the first
7,952 points from the registered statement and measured the next 128
coordinates in 1.673 seconds. This projects to 21.7 hours for the
coordinate section at steady throughput. The two separate runners
reported similar sample times. The full size remained 285,993,340,779
bytes. A separate Linux test matched both groups' compressed encodings
against gnark-crypto for 4,488 scalars at four window widths.
[Registered encoder sample](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46342174054/job/141596138490) ·
[Fixed-base encoding controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46342173930/job/141596138297)

Run `46344233290` attempt 1 compared three encoders on one Linux runner
against the same schema 3 registration and statement. Each trial encoded
and checked the 16-coordinate prefix, then timed the next 1,024
coordinates. The 508,928 sampled points were discarded after counting.

| Fixed-base window | Time for the 1,024 coordinates | Highest process RSS |
| --- | ---: | ---: |
| Unsigned 8-bit | 13.160–13.338 s | 220,488 KiB |
| Signed 12-bit | 9.285–9.292 s | 289,896 KiB |
| Signed 14-bit | 7.926–7.939 s | 368,900 KiB |

The signed 14-bit timing supports its selection as the default. At the
mean sampled rate, the coordinate section projects to 12.9 hours. The
size remains 285,993,340,779 bytes. Complete encryption and opening
require their own timings, including the trailing bases and storage I/O.
[Same-run encoder comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46344233290/job/141602708061)

Run `46347665337` attempt 1 compared two signed 14-bit implementations
on the same registered statement. The earlier Jacobian encoder took
6.979–7.065 seconds for 1,024 coordinates. The affine encoder uses one
batched inversion per window and worker and took 3.917–3.919 seconds.
The mean sampled time fell by 44 percent. At that rate the coordinate
section projects to 6.37 hours for 5,990,416 coordinates. The complete
stream remains 285,993,340,779 bytes for the 35-byte fixture.
The arithmetic tests matched gnark-crypto's compressed G1 and G2 outputs
for 4,488 scalars at each of four window widths and opened the small
ciphertext under the same rules.
[Batched affine timing](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46347665337/job/141613683259) ·
[Point and ciphertext checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46347665442/job/141613683011)

Run `46339422208` attempt 1 at `05ab4ea1fa7fb429f30881a045343f3f9211de4b`
checked the polynomial pairing equations with the wrappers for both
retained Proof B profiles. Each packed witness satisfied the 16,414
retained rows. The changed instance and changed commitment opening were
refused. Both jobs encoded and read the 16-coordinate prefix at the
285,993,340,779-byte full-size projection. The next 128 coordinates took
2.412 seconds for signed Taproot and 2.158 seconds for archive P2WPKH.
[Compact signed Taproot proof](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46339422208/job/141587285366) ·
[Compact archived P2WPKH proof](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46339422208/job/141587285675)

Run `46340215322` attempt 1 at `8f53550b1ec179be016a840650bd1a2248a84b43`
interpolated the compact fixture on an ambient domain of 16,777,216
points. The key quotient, other-copy quotient and remainder had
10,184,720, 10,184,721 and 4,194,304 coefficients respectively. Direct
evaluation matched the three polynomials. Summing the public factors
selected by the witness matched both interpolated witness factors
across 5,990,416 coordinates. Interpolation took 63.028 seconds. The
whole quotient check took 96.72 seconds at 4,013,084 KiB peak RSS.
[Compact quotient and factor qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46340215322/job/141589854289)

### Grouped fixed Miller line factors

The circuit precomputes the four cross-products of the coordinate
ratios used to evaluate the two fixed G2 lines. At each Miller step two
fixed-G2 lines are multiplied using coefficients in the same BLS12-377
extension field. This reduces the number of intermediate words. Each
Groth16 and Pedersen pairing product keeps its own residue check.

Run `46351708532` attempt 1 at `6ac9bc3aa2d25319c3ea371753d89d1933bebbc9`
measured 14,766 retained rows and 5,369,119 witness bits with grouped
lines. The equivalent circuit with individual line factors used 16,414
rows and 5,990,415 bits. Both accepted the same wrapper proof and refused
a changed instance and commitment opening. The direct fixed-line control
matched the native field product, including identity-line inputs.

On the grouped layout, the full quotient used an 8,388,608-point FFT
domain and 7,466,273 selected points. Its independent evaluation matched,
and the process peaked at 2,055,024 KiB RSS. The 77-row ciphertext
projection was 256,301,372,235 bytes for the 35-byte fixture. These results
measure the circuit and selected polynomial domain.
[Grouped Miller qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46351708532/job/141626520147)

Run `46351881502` attempt 1 at `5602140efc3485b208198d79dfe6ce05a769df8d`
reverified the native Proof B from run `46318402491` and generated a
292-byte BLS12-377 proof for it. The grouped verifier accepted the
resulting 5,369,119-bit witness and refused a changed instance and
commitment opening. The job encoded and checked the first 16 coordinate
records using a 35-byte fixture message. It took 812.86 seconds overall
and peaked at 4,821,408 KiB RSS with setup and proof verification included.
[Grouped verifier with the native Proof B](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46351881502/job/141627065716)

Run `46352317847` attempt 1 at `7eeed1f64f5058cfeee6a5e117a99ae08b1fe94b`
also applied gnark's compressed curve-seed exponentiation in both residue
checks. It used 14,188 retained rows and 5,151,213 witness bits. Both
versions of the residue check agreed with final exponentiation for a
pairing product, a nonidentity result, the identity and zero. The full
quotient had 7,248,367 selected points on the 8,388,608-point domain. The
quotient and factor checks used 48.28 seconds and 2,009,944 KiB peak RSS.
[Compressed-square qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46352317847/job/141628420905) ·
[Pinned curve-seed exponentiation](https://github.com/Consensys/gnark/blob/v0.16.5/std/algebra/native/fields_bls12377/e12_pairing.go#L192-L213)

The measured optimized circuit with 103 rows projects to
281,521,190,475 bytes for a 35-byte payload. The arithmetic checks reproduce
that projection using `--matrix-rows 103 --witness-bits 5151213 --row-points 2097152`.
The modulus, row count, norm bound and two column caps for the sampled SIS
reference carry over. The concrete structured security assessment and full
encrypted release require further qualification.

Run `46353139612` attempt 1 at `0d8b33232492175a1527d4004bbfe2fb8f94fb42`
derived a schema 4 registration from the native public instance and key.
The planner selected 281,521,190,475 bytes and refused the original
registration digest for the derived record. The test encoded and read
9,104 points in the 16-coordinate prefix. The next 128 coordinates took
0.635 seconds to encode, projecting to about 7.10 hours for the coordinate
section on that runner. Sealing, I/O, auxiliary bases and opening have
additional costs.
[Schema 4 registration and bounded encoding](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46353139612/job/141630998701)

Run `46353139584` attempt 1 at the same revision reverified the native
Proof B from run `46318402491` and produced a 292-byte wrapper proof.
The schema 4 statement accepted the resulting witness with the optimized
checks. The changed instance and commitment opening were refused. The
103-row encoder and checked reader reproduced the 281,521,190,475-byte
projection and completed the 16-coordinate prefix. The proof, setup and
prefix process took 813.39 seconds and peaked at 4,640,784 KiB RSS.
[Schema 4 witness from the native Proof B](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46353139584/job/141630998675)

### Ciphertext size bound and seeded Miller verifier

The 103-row profile has 6,656 forms. Its rectangular factor grid obeys
`L*R = 3328` and encodes `2*L + 1 + 12*R` points per coordinate. Among
the 18 ordered factor pairs, `L=128` and `R=26` minimize the record at
569 points or 54,624 bytes. At this record width, a 19 GiB allocation
holds at most 373,481 witness bits plus the constant coordinate before
the auxiliary section and header are counted.
[Reproducible layout calculation](../research/authorization-proof/praxis_parameter_check.py)

The seeded Miller experiment starts each loop with a field element `H`
and incorporates its powers in the same squaring sequence as the lines.
For original Miller product `M` the accumulator is `M*H^x`. A checked
inverse and the Frobenius maps impose `(H^p/(M*H^x))^e = 1`, where
`e=(p^6-1)(p^2+1)`. For the cyclotomic order `n=p^4-p^2+1`,
`gcd(p-x,n)=r`, and `e*(p-x)` is invertible modulo `n/r`. This tests
the original nonzero residue condition for each pairing product
independently with a single Miller squaring sequence per product.
[On Proving Pairings](https://eprint.iacr.org/2024/640.pdf)

Run `46406265846` attempt 1 at `c77e90e76f66f692fe8930b469f3cc282d3df9f5`
reverified the archived native Proof B and tested both verifiers on its
292-byte wrapper proof. The seeded verifier refused a changed instance,
a changed commitment opening and an all-zero seed. Both layouts used
the 103-row matrix and encoded and read a 16-record prefix.

| Verifier | Retained rows | Witness bits | Planned ciphertext bytes |
| --- | ---: | ---: | ---: |
| Schema 4 | 14,188 | 5,151,213 | 281,521,190,475 |
| Seeded Miller experiment | 11,960 | 4,320,305 | 236,126,420,331 |

The numerical checks reproduced the candidate size using
`--matrix-rows 103 --witness-bits 4320305 --row-points 2097152`.
The measurement uses a 35-byte fixture and selects the candidate in
the test harness.
[Native Proof B comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46406265846/job/141805301394)

### Shared G2 membership trace and fused Miller square

For the variable G2 point, the Miller loop and the subgroup check use
the same BLS12-377 curve seed `x`. Starting from a finite on-twist point
`Q`, each affine step uses a checked denominator. The final point is
`[x]Q`, which the experiment equates to the twist Frobenius `psi(Q)`.
The Frobenius scales are `(-5)^((p-1)/6)` and `(-5)^((p-1)/4)` in the base
field, from the twist embedding `(w²X,w³Y)` with `w^12=-5`.
[Pinned gnark membership check](https://github.com/Consensys-Incorporated/gnark/blob/6c651a19662077489e8ac7a4b356d05a45a2ca46/std/algebra/native/sw_bls12377/pairing2.go#L489-L521) ·
[Pinned native Frobenius](https://github.com/Consensys-Incorporated/gnark-crypto/blob/1b28c4e97311e794ff62652e118e446ba6239de5/ecc/bls12-377/g2.go#L703-L710)

The fused experiment constrains the next accumulator with
`next*conj(line)=acc^2`. Each line has the form `1+w*h` with `h` in Fp6,
or is a product of two such lines. Both forms are nonzero. The original
update `acc^2*line` and the fused update differ by `line*conj(line)` in
Fp6. Those factors stay in Fp6 through the later squarings and map to
one in the residue check. Each coefficient equality compares two
quadratic products and removes the intermediate squared accumulator.
[Polynomial multiplication and Miller steps](../research/authorization-proof/cmd/release-proof/praxis_wrapper_polynomial.go)

All four layouts use the 103-row matrix and a 35-byte payload in the
comparison. The numerical checks reproduce the fused size with
`--matrix-rows 103 --witness-bits 3502969 --row-points 2097152`.

| Verifier | Retained rows | Witness bits | Planned ciphertext bytes |
| --- | ---: | ---: | ---: |
| Schema 4 | 14,188 | 5,151,213 | 281,521,190,475 |
| Seeded Miller experiment | 11,960 | 4,320,305 | 236,126,420,331 |
| Seeded Miller with shared G2 check | 11,305 | 4,072,993 | 222,615,091,275 |
| Shared G2 check with fused square and line | 9,793 | 3,502,969 | 191,473,125,579 |

Run `46413689607` attempt 1 at `0408f7f74dcb3991f31770b8cc8d7c34b1dd4db3`
reverified the archived native Proof B and exercised each layout with
its BLS12-377 wrapper proof. The fused witness refused a changed
instance, changed commitment opening and zero seed. The G2 membership
control accepted finite subgroup points and refused points outside the
subgroup, off-curve points and infinity.

The fused QAP used 5,600,123 selected points in a domain of 8,388,608.
The quotient identities and the sums of both public factors matched
direct evaluation at field element 5. The factor-stream digest changed
with the instance. Each 103-row layout wrote and read a 16-coordinate
prefix. Experimental registration schema 5 selects the fused verifier.
[Native Proof B, QAP and ciphertext prefix run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46413689607/job/141830856845)

### Bounded coordinate opening measurements

Both Linux jobs at `f84a5829c92471c89d00db29825b80752408f384`, attempt 1,
compared the previous one-record traversal with a windowed reader. The
fixture used 65 coordinate records at the schema 4 point counts with
33 selected records and four Go workers. The correctness test matched
the one-record traversal's sums and the SHA-256 over the coordinate
bytes on a separate 43-record fixture. The controls covered a
wholly skipped window, a partial final window, invalid selected points
in both groups and a truncated unselected record.

| Hosted Linux runner | Record traversal | Windowed traversal | Allocations per scan |
| --- | ---: | ---: | ---: |
| amd64 | 3.472 s | 3.357 s | 452 to 63 |
| arm64 | 2.430 s | 2.393 s | 453 to 65 |

These are medians from three trials with two scans each. The reader
uses about 1 MiB of additional buffering. The full ciphertext and
opening time still require measurements of all coordinates, auxiliary
bases and the registered signed search.
[Linux amd64 measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46357236069/job/141644079481) ·
[Linux arm64 measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46357236091/job/141644079746)

At `8dbd1286c790ca9f4a08e86828a5e70c01242f98` the coordinate reader assigns
each worker a proportional mix of G1 and G2 columns. Each worker adds the
selected records in order for the columns it owns. The comparison used
one 19-record window with 10 selected records and 5,690 distinct nonidentity
points. Both variants used four workers and the same canonical subgroup
decoders. Values are medians of three trials with two operations each.

| Hosted Linux runner | Contiguous columns | Mixed G1 and G2 columns | Median time reduction |
| --- | ---: | ---: | ---: |
| amd64 | 1.113836 s | 1.094731 s | 1.72% |
| arm64 | 0.799754 s | 0.724883 s | 9.36% |

Both jobs passed the coordinate window tests against the per-record sums
and the original byte digest. The latency measurement covers this window's
point decoding and summation. Full opening requires the complete ciphertext,
auxiliary bases and signed search.
[Linux amd64 comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46378085081/job/141710307158) ·
[Linux arm64 comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46378108790/job/141710392964)

The `release-praxis-coordinate-cost` jobs at
`86a3333c0cfb61252598f887d754d95cc452645c` replayed 31 header signatures and
six cut state paths from run `46318402491`, attempt 1. Both reverified
registered Proof B `394c8c0c53b5c747402f0144fedf8415fa1c85ade4a9abe6a9688f0d63f72c6d`
and packed a schema 4 wrapper witness with 5,151,213 bits. The production
encoder wrote 1,024 coordinate records from that statement. Each
55,935,723-byte prefix includes the header and 35-byte fixture payload.
The windowed reader hashed the prefix and used the wrapper witness to
select points. A per-record decoder checked every point in the prefix and
produced the same sums for the selected records.

| Hosted Linux runner | Selected prefix records | Selected full records | Prefix encode | Windowed read | Per-record check | Projected coordinate read |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| amd64 | 509 | 2,447,210 | 10.228 s | 38.120 s | 80.335 s | 50.9 h |
| arm64 | 483 | 2,446,099 | 12.122 s | 35.274 s | 82.133 s | 49.6 h |

The projection scales the in-memory windowed read by the total selected
record count at the sampled rate. The full opening adds storage I/O,
auxiliary combination and signed search. Both jobs used four Go workers
and planned 281,521,190,475 ciphertext bytes for the complete stream.
[amd64 native witness measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46381951703/job/141722929242) ·
[arm64 native witness measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46381975596/job/141723004439)

The G1 coordinate decoder at `6c7cbe9faf4e528e71094d20e8816794dfd8953c`
evaluates the pinned deterministic equation
`phi([x^3-x^2+1]P) = -[x+1]P`. Applying the endomorphism after the scalar
products lets both sides share `[x]P`. Each selected G1 point is checked
for canonical encoding, curve membership and the full subgroup equation.
[Pinned G1 subgroup equation](https://github.com/Consensys-Incorporated/gnark-crypto/blob/1b28c4e97311e794ff62652e118e446ba6239de5/ecc/bw6-761/g1.go#L638-L659) ·
[Pinned seed and endomorphism](https://github.com/Consensys-Incorporated/gnark-crypto/blob/1b28c4e97311e794ff62652e118e446ba6239de5/ecc/bw6-761/bw6-761.go)

Both hosted attempt 1 jobs reverified the archived native Proof B from
run `46318402491` and encoded 1,024 records. On each runner the two
windowed scans used the same 55,935,723-byte prefix and witness selection,
matched its SHA-256, and produced the same group sums as the per-record
decoder. The controls rejected malformed encodings and on-curve points
outside the required subgroup, and opened a complete bounded fixture
under its pinned SHA-256.

| Hosted Linux runner | Selected prefix records | Selected full records | Gnark G1 read | Shared seed G1 read | Projected coordinate read |
| --- | ---: | ---: | ---: | ---: | ---: |
| amd64 | 521 | 2,445,404 | 38.657 s | 35.686 s | 50.40 h to 46.53 h |
| arm64 | 540 | 2,443,191 | 39.302 s | 36.301 s | 49.39 h to 45.62 h |

The projection scales each in-memory scan by the selected record counts
with four Go workers. The full opening also includes storage I/O,
auxiliary bases and the signed search. The planned schema 4 ciphertext
size is 281,521,190,475 bytes for this payload.
The median comparison over 5,690 points took 0.741 s and 0.684 s on
amd64 and 0.726 s and 0.673 s on arm64, with the gnark decoder measured
first on each platform.
[amd64 matched-prefix measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46397365274/job/141774694028) ·
[arm64 matched-prefix measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46397365366/job/141774696146)

At `453749a848753baddea00eecc229b10b42a8bd3a`, the G2 coordinate decoder
checks the pinned deterministic equation
`[w]([x^2](phi(P)-P)+[2]P+phi(P)) = phi^2(P)`, where `w=(x-1)/3`.
Substituting `V=2Y` into the Jacobian doubling formula lets consecutive
doublings share the rescaling at the start and end of each sequence.
The tests matched gnark's Jacobian coordinates, refused the order-three
and mixed-order fixtures and opened the complete bounded ciphertext.
[Pinned G2 subgroup equation](https://github.com/Consensys-Incorporated/gnark-crypto/blob/1b28c4e97311e794ff62652e118e446ba6239de5/ecc/bw6-761/g2.go#L645-L670) ·
[Lange Jacobian doubling](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-0.html#doubling-dbl-2009-l)

Both attempt 1 jobs reverified native Proof B from run `46318402491`.
Each pair of scans used the same 1,024-record prefix, witness selection
and shared seed G1 decoder. Both scans matched the prefix digest and the
group sums from the per-record recheck.

| Hosted Linux runner | Selected prefix records | Selected full records | Gnark G2 read | Repeated doubling G2 read | Projected coordinate read |
| --- | ---: | ---: | ---: | ---: | ---: |
| amd64 | 525 | 2,444,878 | 32.106 s | 31.413 s | 41.53 h to 40.64 h |
| arm64 | 519 | 2,443,987 | 34.952 s | 34.332 s | 45.72 h to 44.91 h |

The projection uses four Go workers and scales the measured in-memory
scan by selected records. The 5,690-point benchmark medians moved from
0.609 s to 0.595 s on amd64 and from 0.671 s to 0.659 s on arm64.
[amd64 G2 measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46401659427/job/141789396663) ·
[arm64 G2 measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46401659605/job/141789396606)

### Registered schema 5 coordinate throughput

At `1216a77a6eb9592f7c72b30e34f5cb01f74e7f03`, the hosted measurement
replayed native Proof B from run `46318402491`, attempt 1, derived the
schema 5 registration, and packed the wrapper witness. The same
offline check used before sealing verified the retained Proof A
fixture at SHA-256
`21fa3c02516d039151c7132c338028054ce1720363c07858366c4294ec56a9a3`.
The artifact selector returned the original attempt's Groth16 recovery
archive, artifact `15343838808`, after the primary runner's recorded
communication failure.
[Original Groth16 recovery](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46318402491/job/141603716348)

Each job encodes 1,024 coordinates in memory using four Go workers and
the full 3,502,969-bit statement. The prefix includes the header and
35-byte encrypted fixture payload and occupies 55,935,723 bytes.
The windowed decoder matches the prefix digest and the sums selected
by the per-record reference. The complete ciphertext plan is
191,473,125,579 bytes with this payload.

| Hosted Linux runner | Selected prefix records | Selected full records | Prefix encode | Windowed read | Projected coordinate encode | Projected coordinate read |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| arm64 | 519 | 1,638,366 | 12.235 s | 34.409 s | 11.63 h | 30.17 h |
| amd64 | 510 | 1,638,828 | 15.726 s | 57.492 s | 14.94 h | 51.32 h |

The encode projection scales by all coordinates including the constant
coordinate. The read projection scales by the selected records. These
estimates use in-memory timings. The measured amd64 encode rate projects
to about one hour below the 16-hour encryptor limit. Full sealing and
opening also include storage I/O, auxiliary processing and signed
search, so the isolated runner still needs its own end-to-end elapsed
times and receipts.
[arm64 schema 5 measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46432167468/job/141894502198) ·
[amd64 schema 5 measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46432167326/job/141894500644)

### Signed opening search at the default table size

In the BW6-761 pairing subgroup, conjugation gives the inverse and
fixes the `B0` coefficients. The search hashes those coefficients to
locate both signs of a baby step. A centered interval spans `2b - 1`
exponents with `b` baby steps. The search still enforces the original
signed bounds and verifies every returned exponent against the full
target group element. The lookup uses a 32-bit tag after indexing the
table with a 64-bit digest prefix. Collision and interval boundary
controls passed with the authenticated ciphertext fixture.
[Pinned target group representation](https://github.com/Consensys/gnark-crypto/blob/1b28c4e97311/ecc/bw6-761/internal/fptower/e6.go#L646-L649) ·
[amd64 controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46359493426/job/141651203687) ·
[arm64 controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46359493261/job/141651203462)

The hosted measurements used the default 268,435,456 baby steps and
four Go workers. Each scan recovered a known signed exponent near the
1,048,576-interval budget. The backing arrays used 4,294,967,304 bytes
at `756d13d9ed3edd745633506c3058b7ea85fdd0f9` and 2,863,311,536 bytes at
`d7ce6d1926f4b6ec6fbe00d1d276bde11c799121`.

| Runner and table | Build | Positive search | Negative search | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| amd64 previous | 1,108.882 s | 3.534 s | 3.556 s | 4,212,640 KiB |
| amd64 serial compact | 991.083 s | 1.629 s | 1.549 s | 2,813,044 KiB |
| amd64 parallel compact | 332.156 s | 1.339 s | 1.370 s | 2,890,760 KiB |
| arm64 previous | 1,573.977 s | 3.237 s | 3.224 s | 4,211,444 KiB |
| arm64 serial compact | 1,368.191 s | 1.354 s | 1.439 s | 2,811,700 KiB |
| arm64 parallel compact | 348.654 s | 1.390 s | 1.403 s | 2,888,436 KiB |

All runs completed on attempt 1. The fixtures measured the signed search
with the full table allocation. The registered payout opening still
requires the complete sealed ciphertext and its native Proof B.
[amd64 previous](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46357884683/job/141646136751) ·
[amd64 serial compact table](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46359493522/job/141651204008) ·
[arm64 previous](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46357884524/job/141646136180) ·
[arm64 serial compact table](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46359493518/job/141651204215)

At `2b6e3b18059e22b3fb5c2fd52825189f83cb2ca1`, four workers build
disjoint exponent ranges and atomically insert the tag and its one-based
index into each slot. The default table still uses 2,863,311,536 bytes
for its entries. The race detector checked collisions and simultaneous
insertion, and the full-size table recovered both signed scan fixtures
on each hosted runner. Exact target-group exponentiation checks each
returned result.
[amd64 parallel table](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46367102041/job/141675230309) ·
[arm64 parallel table](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46367101810/job/141675229499)

At `116890d6f425808a92079e670acb65f4414cabee`, the lookup hashes the reduced
Montgomery words of the three `B0` coefficients directly. Conjugation
leaves these coefficients fixed and exact exponentiation verifies each
candidate. The controlled comparison used 128 target-group elements,
with medians from three trials on each runner.

| Hosted Linux runner | Field-byte digest | Montgomery-word digest | Full table build | Positive scan | Negative scan |
| --- | ---: | ---: | ---: | ---: | ---: |
| amd64 | 413.6 ns | 224.3 ns | 304.303 s | 1.218 s | 1.201 s |
| arm64 | 796.1 ns | 219.0 ns | 309.364 s | 1.235 s | 1.286 s |

Each job built the 268,435,456-step table and recovered both fixture
exponents under the 1,048,576-interval scan budget. The tests checked
equivalence across multiplication, exponentiation, decoding and inversion.
Both platforms also passed the collision and concurrent insertion controls.
[Pinned BW6-761 field representation](https://github.com/Consensys-Incorporated/gnark-crypto/blob/1b28c4e97311e794ff62652e118e446ba6239de5/ecc/bw6-761/fp/element.go) ·
[amd64 signed search](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46379574361/job/141715165430) ·
[arm64 signed search](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46379593664/job/141715232454)

At `081dc92a6b325abea395f1347672c2602e9e30b7`, the signed search advances
only the `B0` coefficients needed by the lookup index. For a step `s` in
the checked target subgroup, `s + s^-1 = 2*s.B0` lies in the cubic
subfield. The recurrence `z[n+1] = (s + s^-1)*z[n] - z[n-1]` therefore
holds on `B0` and uses one cubic-field multiplication per step. The
search checks candidate exponents in the full target group.
[Pinned BW6-761 target-group arithmetic](https://github.com/Consensys-Incorporated/gnark-crypto/blob/1b28c4e97311e794ff62652e118e446ba6239de5/ecc/bw6-761/internal/fptower/e6.go)

| Hosted Linux runner | Full-group traversal | Cubic-field traversal | Full table build | Positive scan | Negative scan |
| --- | ---: | ---: | ---: | ---: | ---: |
| amd64 | 2,803 ns/op | 1,062 ns/op | 124.383 s | 0.499 s | 0.514 s |
| arm64 | 4,220 ns/op | 1,551 ns/op | 126.309 s | 0.566 s | 0.500 s |

The traversal columns are medians of three runs that advance and hash
one value per iteration. Each full fixture built the 268,435,456-step
table with four workers and recovered both signs under the 1,048,576
interval budget. The controls also checked exact coefficient equality
for both traversal directions, interval boundaries and collision handling.
[amd64 trace qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46390286635/job/141750748803) ·
[arm64 trace qualification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46390286664/job/141750750485)

The hosted `capture` mode passed the three-call proposal capture, the
Bitcoin regtest target check and the persisted devnet preflight on
Linux amd64 at `74c81ccabd03fda36c3d9ad8cbbcec347418f23f` and Linux
arm64 at `5a0b4da16da69fcf4adfdd16a48eaeac735a3bac`. Both jobs
published the proposal evidence on attempt 1. The full encryption job
requires a managed ciphertext allocation and a separate devnet fixture
workspace for the dependency and container setup.
[amd64 proposal capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46358415625/job/141647802236) ·
[arm64 proposal capture](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46359149648/job/141650103071)

### Auxiliary opening with the retained native Proof B

The `release-praxis-auxiliary-cost` jobs at
`26c247f2adbdec07667d3226c17921a34bd96ab0` replayed the signed native
checkpoint and reverified the registered Proof B from run `46318402491`,
attempt 1. Both jobs prepared a BLS12-377 wrapper and packed its witness
into the schema 4 statement with 14,188 retained rows and 5,151,213 bits.
The experiment folded selected coordinates in the scalar field using
the encryptor's coins. It encoded and read the entire 141,276,192-byte
auxiliary section with the normal opening arithmetic. The resulting
pairings matched the signed-search equation at the sampled randomizer
sum and authenticated the fixture payload.

| Hosted Linux runner | Witness preparation | Scalar fold | Auxiliary encoding | QAP quotient | Auxiliary combination | Process peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| amd64 | 45.569 s | 13.148 s | 12.518 s | 29.754 s | 507.734 s | 4,839,076 KiB |
| arm64 | 31.349 s | 16.975 s | 12.970 s | 30.583 s | 497.811 s | 4,841,504 KiB |

Execution took 1,374.38 seconds on amd64 and 1,291.10 seconds on arm64,
including the wrapper setup and prover. The recorded timings use folded
coordinate sums and a known search target exponent. The registered
payout still requires the complete ciphertext in the same-attempt
devnet run.
[amd64 auxiliary measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46363179235/job/141662766428) ·
[arm64 auxiliary measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46363178946/job/141662766100) ·
[Praxis v1, Lemma 5.4](https://arxiv.org/pdf/2611.28552v1#page=33)

Run `46367101785` at `2b6e3b18059e22b3fb5c2fd52825189f83cb2ca1`
extended the ARM64 fixture through the production signed search. It
reverified the same archived Proof B, built the schema 4 witness,
folded its selected coordinates, and combined the 141,276,192-byte
auxiliary section. With 268,435,456 baby steps and a budget of
34,359,738,368 giant-step intervals, the search recovered the sampled
target exponent and authenticated the fixture payload. This sample
took 2,014.766 seconds for table construction and search together. The
whole test process took 3,307.12 seconds with 6,129,252 KiB peak RSS.
[ARM64 signed search with native Proof B](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46367101785/job/141675230331)

Run `46390286861` attempt 1 at `081dc92a6b325abea395f1347672c2602e9e30b7`
reverified the same archived Proof B on Linux arm64 and opened the auxiliary
fixture with the cubic-field traversal. The fixture folded the coordinate
contributions from a 5,151,213-bit schema 4 witness and combined the
141,276,192-byte auxiliary section. The signed search recovered the sampled
exponent with the default table and interval budget in 595.470 seconds and
authenticated the fixture payload. The whole process took 1,895.80 seconds
and peaked at 6,110,772 KiB RSS. Each native fixture samples its own exponent.
[arm64 trace search with native Proof B](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46390286861/job/141750750254)

The schema 5 opening measurement derives a pinned registration from the
retained pre-Settlement record and packs the wrapper proof under that
registration. It serializes 16 coordinate records and reads them with the
production windowed decoder. The selected suffix coordinates are folded
over the scalar field using the same encryption coins. The decoder sums
and the suffix contribution are combined with the encoded auxiliary
section before the production search and payload authentication.
[Honest combination identities in Praxis v1](https://arxiv.org/pdf/2611.28552v1#page=33)

Linux arm64 run `46423678399` attempt 1 at
`456fac29486b7f3c336eea6c00f4f0c28ca45ed0` reverified the archived native
Proof B from run `46318402491` and packed its wrapper proof into the
registered schema 5 statement. The witness used 3,502,969 bits. The
encoded prefix occupied 874,730 bytes including the header and encrypted
fixture payload. The reader combined it with the folded suffix and the
126,891,552-byte auxiliary section.

With the production budget of 268,435,456 baby steps and 34,359,738,368
giant-step intervals, the signed search recovered the sampled exponent
in 1,101.763 seconds and authenticated the fixture payload. The test
process took 2,301.12 seconds and peaked at 6,090,204 KiB RSS, including
wrapper setup and proving. The same-attempt devnet release requires the
complete encrypted coordinate stream and the original payout bytes.
[Registered schema 5 opening measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46423678399/job/141865054431)

At `c4fe3c1fb7a8a18b4e207b1a319bdffc44ba3407` the payout decryptor
checks the stream's pinned SHA-256 before starting the signed search.
The opening tests checked digest mismatch, a changed byte in an
unselected coordinate, a truncated auxiliary section and trailing
bytes after the stream. Both Linux jobs passed.
[amd64 opening controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46363645956/job/141664218522) ·
[arm64 opening controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46363645839/job/141664218358)

### Numerical checks for the compact Praxis parameters

The compact profile has 5,990,415 Boolean coordinates and 10,184,721
selected evaluation points. Using these dimensions, the BW6-761 scalar
modulus and the published choices of search range and threshold, exact
rational arithmetic satisfies the numerical inequalities (P1)–(P5) at
`lambda = 100`. For (P3), the check exhibits constants for (I1)–(I6)
with the integer norm bound `beta = 2^269`. The upper bound `E(2)` is
about `2^-123`, and the endpoint margin at `2^101` is about `8.34e-7`.
This supplies a candidate Module-SIS instance over the degree-64 ring
with 77 rows and 93,601 columns. Concrete hardness for that instance
and the correspondence between the proof model and the implemented
ciphertext format require separate qualification.
[Reproducible arithmetic](../research/authorization-proof/praxis_parameter_check.py) ·
[Praxis v1, Theorem 5.9](https://arxiv.org/pdf/2611.28552v1#page=34) ·
[Praxis v1, Lemma B.7](https://arxiv.org/pdf/2611.28552v1#page=53)

The `praxis-demo` project reports 2,411,777 witness bits for its direct
BN254 Groth16 encoding at `1fe8bf12fe4da42db937c37c8fa6454573bc1fed`.
Its compiler takes a fixed public input sum and a three-point proof.
The vault's retained proof has a proof-dependent public input sum and
requires the commitment transcript and Pedersen equation. The prototype's
reported bit count also exceeds the necessary BN254 bound above. Its
`FullyAdmissible` predicate checks the chunk and domain conditions in (P1)
and the Module-SIS matrix aspect ratio. A direct encoding for the vault
must retain both verifier equations and establish its own parameters.
[Prototype measurements](https://github.com/redstar-systems/praxis-demo/blob/1fe8bf12fe4da42db937c37c8fa6454573bc1fed/docs/WHITEPAPER.md) ·
[Verifier interface](https://github.com/redstar-systems/praxis-demo/blob/1fe8bf12fe4da42db937c37c8fa6454573bc1fed/bqs/groth16_bqs.go#L723-L734) ·
[Parameter checks](https://github.com/redstar-systems/praxis-demo/blob/1fe8bf12fe4da42db937c37c8fa6454573bc1fed/praxis/spectrum.go#L129-L132)

### Three-point SP1 wrapper and the 10 GiB target

The SP1 6.1.0 guest takes the compressed bytes of the original gnark
Proof B and verifying key, together with the registered instance. It
checks subgroup membership, derives the SHA-256 commitment challenge,
and checks the Groth16 and Pedersen equations independently. The public
journal contains the 32-byte instance followed by the SHA-256 of the
original key. The source audit reconstructs the pre-Settlement
registration from the recorded contract and signed Taproot payout
before providing the archived inputs. The Linux native verifier
accepted those inputs and refused changes to the instance, key profile,
proof points, commitment count and commitment opening.
[Archived Proof B verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46575308891/job/142396201968)

The three-point SP1 Groth16 verifier has five public scalars. A release
registration must fix the program key hash, SHA-256 public journal
digest, successful exit code, recursion verifying-key root and proof
nonce. The current layout measurement uses the pinned SP1 Groth16 key
and the fixed linear combination for the all-zero input fixture. It
measures the linked verifier shape before fixing the vault's five
outer public scalars.
[SP1 6.1.0 verifier](https://github.com/succinctlabs/sp1/blob/d454975ac7c1126097e36eceda9bce2cb9899da4/crates/verifier/src/groth16/mod.rs#L104-L139) ·
[Direct layout measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46575823109/job/142397926642)

The smallest measured linked layout has 5,696,776 Boolean coordinates
and 58,935 constraints. At the paper's factor grid, individually
encoded BN254 points would occupy 123,653,903,552 bytes (115.16 GiB)
before the header and payout. The layout also exceeds the 1,255,991-bit
necessary admissibility bound at the paper's security level. The
coordinate records alone use 21,536 bytes per bit, so a 10 GiB stream
with this grid requires at most 498,578 witness bits even before
auxiliary terms. The existing BW6-761 plan is 191,473,141,928 bytes
including the maximum payout. These results are size calculations
from compiled dimensions. A complete ciphertext stream and opening
remain to be demonstrated.
[Direct layout measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46575823109/job/142397926642) ·
[Praxis v1, Proposition 5.7 and Table 4](https://arxiv.org/pdf/2611.28552v1#page=33)

Recomputing Table 4 with standard 32-byte G1 and 64-byte G2 point
encodings gives 8,483,977,530 bytes (7.90 GiB) including the paper's
410-byte allowance for the remaining fields. The authors report
7.88 GiB for their compact verifier relation and batch point
compression. The difference from the measured vault layout is
primarily the verifier encoding. The next size target is a dedicated
BN254 pairing relation with fewer than 498,578 Boolean coordinates
and independently checked bounds for the selected profile.
[Praxis v1, Sections 6.1–6.3](https://arxiv.org/pdf/2611.28552v1#page=35)

The measured Miller accumulator stages account for 3,150,352 of the
5,696,776 bits. The variable G2 line stages account for another
1,082,700 bits. Compiling fixed pairing lines as literal circuit
constants still yielded 5,696,776 bits at the 2,047-product budget.
The existing fixed-input representation already achieves that
projection and compiles the layout faster. The experimental
specialization was reverted.
[Stage breakdown](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46578782225/job/142407814327) ·
[Fixed-line experiment](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46579229768/job/142409302892)

Linux x86-64 run `46578723016` attempt 1 at
`34a48948b2480a45b84445165a3a0303d6461f83` executed the guest on
the original Proof B and matched the registered 64-byte public
journal. The guest used 7,426,519 instructions. The changed
commitment opening exited with status 1 and an empty journal.
The process peaked at 7,072,976 KiB RSS. The executed ELF SHA-256 was
`dffbf63cdb858a4a20f231ada3a76beb97ef5f406401f5be71cca9dbb89b192a`.
Independent hosted builds reported distinct ELF digests despite
matching execution counts. Registration needs the exact deployed ELF
and program key. Groth16 proving and a full ciphertext opening remain
future qualification steps.
[SP1 execution and rejection](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46578723016/job/142407620382)

#### BN254 arithmetic reductions

The next measurements kept the SP1 6.1.0 verifier key, fixed-input
layout fixture, factor grid and 2,047-product budget. The three
changes were cumulative.

| Verifier layout | Boolean coordinates | Constraints | Encoded point bytes |
| --- | ---: | ---: | ---: |
| Original linked layout | 5,696,776 | 58,935 | 123,653,903,552 |
| Direct output binding for Miller products and G2 lines | 5,399,400 | 54,087 | 117,248,748,928 |
| 16-bit windows for canonicality | 5,015,856 | 54,087 | 108,987,629,568 |
| Pairwise multiplication of sparse Miller lines | 4,871,008 | 52,855 | 105,867,761,664 |
| Linked canonical bounds and G2 subgroup test | 3,974,078 | 37,756 | 86,548,867,936 |

The final accumulator and G2 line coefficients now serve directly
as the bounded outputs of the modular reductions. Their constraints
still check the quotient and carries. Canonicality selects one
16-bit window from the existing limb bits and verifies its prefix
gap against the modulus. The Miller loop multiplies two sparse
lines before updating the accumulator, using the product's five
positions in the quadratic tower.
[Output-binding measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46580611538/job/142413918133) ·
[Canonicality measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46580825671/job/142414685953) ·
[Sparse-line pair measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46580953129/job/142415088997)

In the linked Miller stages, the accumulator and residue factor
consume already checked outputs. The G1 normalization and G2
line stages establish the corresponding canonical input bounds.
Explicit limb widths remain in the consumer so that the Boolean
encoder packs the shared wires at their proven widths.

For twist membership, let `Q` be the variable G2 point, `s` the
BN254 seed and `F = 2ψ³ − ψ² − ψ − 1` the short-vector
endomorphism. The Miller trajectory already computes `[6s+2]Q`.
Subtracting `[2]Q` yields `[6s]Q`. The circuit checks the twist
equation and `F([6s]Q) = [6]Q`. The twist order is `r(2p−r)`
and is coprime to six, so this equality is equivalent to
`F([s]Q) = Q`. The retained proof point passed. An altered loop
point failed, and an on-curve point outside the subgroup failed
with its actual Miller endpoint.
[Short-vector test, Example 1](https://eprint.iacr.org/2022/348.pdf#page=12) ·
[Twist cofactor, Example 1](https://eprint.iacr.org/2022/352.pdf#page=15) ·
[Subgroup controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46582312407/job/142419644344)

The latest layout projects 80.60 GiB for encoded points before the
payout and header. It exceeds the 1,255,991-bit necessary bound for
the paper's 100-bit BN254 parameters. Miller accumulator steps use
2,528,992 coordinates and G2 line steps use 904,892.
[Linked layout measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46582422865/job/142420016265)

#### Reproducible SP1 guest build

The hosted workflow uses fixed build directories in each fresh
runner and remaps paths emitted by Rust. Two independent Linux
x86-64 builds at `a08e1986fdfc1828711c2f0e52155aa6fe9f1d4c`
produced ELF SHA-256
`64c801e35e2e0d044b6875f6a58a4fe945d4c8c7ed3b15bf6c950f3c2d67b1a9`
and Cargo lockfile SHA-256
`f8df9201cc6b14bd83f5f0bfb9d67a5546c6f469107fba69dffbaa5fad429be6`.
The lockfile digest identifies the dependency graph used by these
two builds. The workflow currently generates that lockfile, so a
later dependency resolution must be checked against the digest.
[First independent build](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46581177283/job/142415843292) ·
[Second independent build](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46581177922/job/142415845666)

Run `46581645712` at `11851075a6296538f070758df52679d2a291d806`
executed that ELF on the archived Proof B. It matched the registered
64-byte journal and refused the changed opening with exit code 1
and an empty journal. The SDK then derived the program verifying
key `004e38a45e9b0c0f3f007a149dddeb9b4d2c682a47977bc75aa56b2e63013511`.
The layout test reconstructs the five public scalars using the
program key, the independently hashed archived instance and Proof B
key, success exit code, recursion root and zero nonce. It folds
those scalars into the pinned SP1 Groth16 verifying key before
compiling the BN254 relation.
[Guest execution and public scalars](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46581645712/job/142417412321)

With those exact public scalars, the measured layout confirmed
3,974,078 Boolean coordinates and 86,548,867,936 encoded point
bytes. The run reconstructed the release registration and compiled
the verifier relation. It did not produce an outer Groth16 proof
or serialize a ciphertext.
[Layout with the replayed release statement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46583612193/job/142423987110)

#### Quotient experiment and fused G2 equations

The quotient experiment represented a nonzero Miller accumulator
modulo `Fp6*` with six ratio coefficients and a chart bit. It
checked cross multiplication at each step and linked the terminal
class to the full-field residue equation. The archived native
pairing passed, including the resulting Boolean witness. The
controls rejected zero representatives and changed charts.

With the same retained SP1 public inputs and product budget, the
quotient experiment required 4,194,336 Boolean coordinates and
91,292,984,992 encoded point bytes (85.02 GiB). The full-field
layout required 3,974,078 coordinates and 86,548,867,936 bytes
(80.60 GiB). The quotient saved shared coordinates, while the
cross multiplications used more private coordinates. The full-field
encoding was kept.
[Quotient and full-field comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46584906370/job/142428307030)

The full-field encoding combines each G2 coordinate update into
a signed sum of products, binds the resulting coefficients to the
linked point and uses bounded equations for doubling and addition
slopes. For a paired sparse Miller line, the coefficients at
powers one and three are sums, which require a one-bit modular
wrap. With the same five public scalars, the latest run measured
3,332,382 Boolean coordinates and 29,108 constraints. The padded
evaluation domain is 134,217,728 points. The resulting projection
is 72,263,905,952 bytes (67.30 GiB) for encoded points before the
header and payout. BN254 and BW6-761 regressions passed for both
retained proof profiles.
[Retained statement measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46586096504/job/142432251937) ·
[BN254 and BW6-761 regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46586096560)

The hosted compressed-proof mode checks the guest lockfile and
ELF digests and the program key from the retained statement. It
uses the local CPU prover, checks the public journal, and retains
a verified compressed proof with a 16 MiB serialization limit.
This mode supplies an intermediate proof for the outer Groth16
wrap. The complete ciphertext remains subject to the 10 GiB
target and a full opening.

Allowing 254-bit representatives for internal Miller residues
removes the need to prove canonicality at each intermediate field
output. Each bounded reduction checks the quotient and carries
against the larger operand interval. Linked outputs still use
canonical representatives. The signed sum uses a bias that is a
multiple of the base modulus, so it preserves the residue. Tests
accepted the largest 254-bit operand and rejected an incorrect
remainder and an out-of-range operand on both circuit fields.

With the same retained public statement, the layout now has
3,291,606 Boolean coordinates and 26,516 constraints. The projection
is 71,385,635,392 encoded point bytes (66.48 GiB). This still exceeds
both the target and the necessary numerical bound for the 100-bit
BN254 profile. The operation and subgroup regressions passed in
both retained proof profiles.
[Bound and layout measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46586805006/job/142434591740) ·
[Release relation regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46586804727)

Two fixed lines at the same Miller position now contribute a product
with five coefficients computed from the verifying key. The verifier
proves the two squared G1 scales and their product once and reuses
them in the double-add rounds and the Frobenius tail. The variable
lines remain bound to the proof's G2 point. The circuit rejects a
changed scale product, and the native line-by-line trace checks the
same final accumulator.

Run `46588446147` used the original registered Proof B in source
run `46318402491`, attempt 1. At the 2,047-product budget, the layout
has 3,196,084 Boolean coordinates and 25,061 constraints. Its encoded
point projection is 69,328,195,744 bytes (64.57 GiB) before the header
and payout. The BN254 and BW6-761 regressions passed for both proof
profiles. The layout still exceeds the 10 GiB target and the necessary
100-bit numerical bound.
[Retained statement measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46588446147/job/142440004802) ·
[Release relation regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46588222705)

The next encoding moves line and residue factors across a product
equality by conjugating them in `Fp12/Fp6`. For nonzero `L`, the
representatives `L` and `1/conjugate(L)` differ by `L*conjugate(L)`
in `Fp6*`. For example, one doubling round now checks
`after*conjugate(L) = before²` with one bounded reduction per
coefficient. This removes both the separate square output and the
second reduction. With a residue factor, the circuit first fuses the
square with that factor, then fuses two line products. Normalized
lines are nonzero, and the linked inverse-product check ensures the
residue factors are nonzero. The native trace checks the ratio to
the former accumulator for membership in `Fp6*` and folds it into
the terminal correction. The final-exponentiation predicate stays
the same.

With the original five public inputs and the same product budget,
run `46589818293` measured 2,432,804 Boolean coordinates and 20,885
constraints. Individually encoded points are projected at
52,887,977,184 bytes (49.26 GiB) before the header and payout.
The two retained proof profiles passed the linked BN254 and
BW6-761 checks, including the changed-accumulator and zero-residue
controls. The estimate exceeds the 10 GiB target and the necessary
100-bit numerical bound. Full encryption and opening are pending.
[Fused layout measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46589818293/job/142444617745) ·
[Release relation regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46589818546)

Repeating the measurement with different limits on the number of
products per row found that 255 products preserve both dimensions.
The domain is 16,777,216 points, down from 134,217,728, and the
point projection is 52,482,273,600 bytes (48.88 GiB). This profile
fits the linked quotient implementation's coefficient buffer bound.
The run did not allocate those buffers or build the full quotient.
[Product budget comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46590366497/job/142446453392)

#### Packed integer carry equations

The direct arithmetic encodes base-field elements in six 48-bit
limbs. Its signed carry equations certify 288 low bits on BN254
using blocks of 192 and 96 bits, and 192 low bits on BW6-761. A
separate scalar congruence completes the exact integer equality.
On each block, the circuit multiplies one left limb by a linear
combination of right limbs. This is the same schoolbook product
over the selected columns with fewer quadratic terms. The transcript
reassembles the original 32-byte big-endian coordinate serialization.

| Limb and product encoding | Boolean coordinates | Evaluation points | Encoded point bytes |
| --- | ---: | ---: | ---: |
| 64-bit limbs | 2,432,804 | 16,777,216 | 52,482,273,600 |
| 48-bit limbs with individual column products | 2,349,842 | 33,554,432 | 50,753,320,288 |
| 48-bit limbs with grouped products | 2,185,250 | 16,777,216 | 47,150,230,496 |
| 18-bit limbs with grouped products | 2,418,052 | 33,554,432 | 52,222,489,280 |

The grouped 48-bit layout was retained. Its 19,985 constraints and
2,185,250 Boolean coordinates project 43.91 GiB of encoded points
before the header and payout. The first 48-bit regression runs
found that rejection controls used fixed row counts for the old
radix. After those controls were tied to the current limb count,
the signed Taproot and archived P2WPKH runs passed the BN254 and
BW6-761 checks. The 10 GiB ciphertext and full opening are pending.
[Individual columns](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46591071196/job/142448764739) ·
[Grouped products](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46591474071/job/142450113989) ·
[18-bit experiment](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46591808491/job/142451235536) ·
[Release relation regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46591634131)

#### Direct Miller rows and terminal equality

Gnark's automatic linear compression can allocate field-sized wires
for long sums in the Miller equations. Keeping those sums in the
compiled equations lets the Boolean lowering substitute the original
products directly. With 48-bit limbs the change left the measured
layout unchanged. With 18-bit limbs it reduced the projection to
43,781,943,712 bytes (40.78 GiB). That layout uses 2,020,796 Boolean
coordinates, 25,401 constraints, and a 67,108,864-point evaluation
domain. The larger domain still fits the quotient buffer model.
[Gnark's compression rule](https://github.com/Consensys/gnark/blob/v0.16.5/frontend/cs/r1cs/builder.go#L487-L505) ·
[48-bit comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46593294962/job/142456159358) ·
[18-bit comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46593318442/job/142456238093)

The terminal residue equation now checks the two products directly.
It computes `inverse^(p^3+p)` as `(inverse*inverse^(p^2))^p`, reusing
the same `p^2` power on the other side. The linked accumulator uses
bounded representatives between Miller transitions. The terminal
and fixed-factor equations still require canonical coordinates.
This measured 1,975,018 Boolean coordinates and 23,393 constraints,
for a projection of 42,795,935,552 bytes (39.86 GiB). The original
archived proof regressions passed on BN254 and BW6-761.
[Terminal equality measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46593677382/job/142457436287) ·
[Original proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46593677244)

The tower multiplication groups products with the same left
coefficient by adding their signed right coefficients first. The
integer hints and bounds still use the original terms. The same
substitution now fits the 511-product budget. The selected layout
has 1,972,986 Boolean coordinates, 23,385 constraints, and a
33,554,432-point evaluation domain. Its point projection is
42,636,253,152 bytes (39.71 GiB) before the header and payout.
[Grouped coefficient measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46594047796/job/142458659553)

The hosted compressed SP1 proof attempt ended when its runner lost
contact with GitHub. The available record establishes the runner
failure and provides no compressed proof artifact. The retry gives
the host build and the prover separate capped services and records
their exit status and observed peak memory. It requires the same guest
ELF and registered instance.
[Runner failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46586257707/job/142432789641) ·
[Resource-bounded retry](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46593879051)

#### Short reductions for fixed Miller coefficients

The Euclidean algorithm derives a signed numerator `a` and positive
denominator `b` for each fixed verifying-key coefficient `c`. It
maintains `a = b*c (mod p)` and stops when the remainder fits in 128 bits.
The denominator also fits within 128 bits. The linked verifier binds
these coefficients to the same fixed lines as before. It checks a
multiplication with optional offset `e` through
`a*x + b*e - b*z = p*q`, with `e` equal to zero or one.
The shifted quotient uses 132 bits. A separate scalar congruence and
one 216-bit carry block establish the exact integer equality on both
circuit fields. Biased numerator limbs preserve their sign across a
BN254-to-BW6-761 lift.

The fixed-line measurement yielded 1,921,924 Boolean coordinates,
23,429 constraints and an encoded point projection of 41,536,433,376
bytes (38.68 GiB). The evaluation domain has 33,554,432 points.
The bounded operands passed the arithmetic controls, and both retained
proof profiles passed the BN254 and BW6-761 regressions.
[Fixed-line measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46595070708/job/142462034318) ·
[Release relation regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46595070760)

The real Frobenius coefficients in the terminal stage use the same
short reduction. The point controls now visit every limb after the
radix change. Both circuit fields accept values whose only set limb
is the highest one and reject the all-zero control. With these
changes the selected layout has 1,920,434 Boolean coordinates and
23,419 constraints. Its point projection is 41,504,340,416 bytes
(38.65 GiB) before the header and payout.
[Updated layout and controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46595500666/job/142463482053)

#### Evaluated variable lines and paired coefficients

The linked G2 trace emits the evaluated line coefficients. It binds
the constant coefficient `C4` directly through `Y*C4 = slope*X_G2 - Y_G2`,
where `Y` is the same checked G1 coordinate used in Miller normalization.
This removes the separate remainder for the unevaluated line intercept.
At powers 1 and 3 of a paired line, the next tower product consumes the
two canonical summands in place of a separately reduced coefficient.
The integer hints and carry bounds account for each signed term.

| Linked verifier | Boolean coordinates | Constraints | Evaluation points | Encoded point bytes |
| --- | ---: | ---: | ---: | ---: |
| Evaluated variable lines | 1,776,818 | 20,163 | 33,554,432 | 38,411,008,448 |
| With paired line sums folded into the next product | 1,694,010 | 15,675 | 16,777,216 | 36,569,522,336 |
| With the evaluated intercept reused in G2 point updates | 1,693,614 | 15,675 | 16,777,216 | 36,560,992,928 |

The last layout uses `y' = Y*C4 - slope*x'` to reuse the checked intercept
in the G2 point update. A rejection control changes the output Y while
preserving the checked line. All three layouts passed the archived signed
Taproot and P2WPKH proof controls on BN254 and BW6-761. The last layout
projects 34.05 GiB of encoded points before the header and payout. It
still fails the necessary numeric bounds for the tracked Praxis profile
and exceeds the 10 GiB target. The measurement compiled the relation
and calculated its point count. A complete ciphertext remains to be
generated.
[Evaluated lines layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46596615952/job/142467216335) ·
[Evaluated lines regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46596615848) ·
[Paired sums layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46596819400/job/142467891038) ·
[Paired sums regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46596820026) ·
[Reused intercept layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46597227612/job/142469265352) ·
[Reused intercept regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46597228012)

The bounded SP1 attempt reproduced the pinned guest and executed the
registered Proof B statement in 7,426,519 cycles. It rejected a changed
opening and reached the 11 GiB service memory cap during compressed
proof generation. The retry keeps the guest and statement pins, lowers
the core and recursion worker counts and queue capacities, and reduces
the trace chunk sizes under the same service cap.
[Measured memory failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46593879051/job/142458103772) ·
[Single-worker retry](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46596225815/job/142465918368)

#### Scaling the variable G2 trajectory

Let `s = -X_G1/Y_G1` for the checked G1 point `A`. Rescale the variable
G2 point by `(x,y) -> (s^2*x,s^3*y)`. The slope on that curve equals
`C3`, which the Miller product already consumes. The line intercept
on the image curve is `(s^3*Y_G1)*C4`. The curve has the same group
formulas under this isomorphism, and the scale is in the base field,
so it commutes with the tail Frobenius maps. The circuit checks the
scale is nonzero and binds the scaled base and end of the signed loop
to the original proof point and the input to the subgroup check. This
keeps the subgroup equation on the original twist. The BN254 base
field has `p = 7 mod 12`, so `3` is a nonsquare and a finite G1 point
on `y^2 = x^3 + 3` has nonzero `x`.

The scaled trace lowers the private variable-line count from 418,194
to 312,594 Boolean coordinates. The complete measured layout has
1,595,310 Boolean coordinates, 14,740 constraints, a 16,777,216-point
evaluation domain and a projection of 34,443,632,032 encoded point
bytes (32.08 GiB) before the header and payout. Both archived proof
profiles passed the BN254 and BW6-761 regressions, including a change
to the unscaled loop endpoint that the scaling stage must refuse.
The arithmetic layout still exceeds the 10 GiB target and the necessary
numeric bounds for the tracked Praxis profile.
[Scaled layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46598117759/job/142472243792) ·
[Archived-proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46598117953)

#### Direct G2 coordinate differences

The slope equations distribute `slope*(X2-X1)` over the two products
of canonical coordinates. The second slope of a double-add uses the
same expansion for each slope. The circuit checks that exactly one
signed limb difference is selected and that its magnitude is positive.
This establishes a nonzero denominator without a reduced Fp2 witness.
The focused checks accept differences at the highest limb and at both
signs of the largest low limb. Equal coordinates fail even when the
hint selects a limb. BN254 and BW6-761 passed those checks and both
archived-proof regression profiles.

The selected layout uses 1,555,998 Boolean coordinates and 13,123
constraints. Its 16,777,216-point evaluation domain projects
33,596,894,432 encoded point bytes (31.29 GiB) before the header and
payout. The tracked Praxis profile still exceeds the necessary numeric
bounds and the 10 GiB target. A full ciphertext has yet to be measured.
[Layout and denominator controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46598912099/job/142474886870) ·
[Archived-proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46598911660)

The nonzero guards for the G2 tangent, scaling factors and target-field
residues use the known bound on their sum of limbs. Subtracting one
from the sum stays within that bit width exactly when the sum is
positive. This reduces the selected layout to 1,544,221 Boolean
coordinates with the same 13,123 constraints and evaluation domain.
The point projection is 33,343,230,688 bytes (31.05 GiB). The high-limb
and all-zero controls pass on both circuit fields.
[Bounded nonzero checks and layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46599655904/job/142477380087) ·
[Archived-proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46599655167)

The single-worker SP1 retry ran the registered guest for 7,426,519
cycles and rejected the changed commitment opening. Compression ran
for about 495 seconds before the service reported `oom-kill` at the
11 GiB memory cap. The next attempt limits the common CPU proving
semaphore from four permits to one in the pinned host source. The
workflow checks the upstream and patched source digests, retains the
same guest ELF and registered statement, and keeps the service cap.
[Single-worker failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46596225815/job/142465918368) ·
[Pinned SP1 worker builder](https://github.com/succinctlabs/sp1/blob/d454975ac7c1126097e36eceda9bce2cb9899da4/crates/prover/src/worker/builder.rs#L299-L328) ·
[Shared-permit retry](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46599520449)

#### Bounded internal Miller factors

Miller line evaluation and line-pair products use 254-bit representatives
for their internal residues. Each reduction still certifies equality
modulo the BN254 base-field modulus. The subsequent tower equations use
the full 254-bit operand bounds. Input point coordinates, linked scales
and the terminal residue equation retain their canonical checks.

| Limb width | Selected product budget | Boolean coordinates | Constraints | Evaluation points | Encoded point bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 18 bits | 511 | 1,519,141 | 11,539 | 16,777,216 | 32,803,034,848 |
| 24 bits | 255 | 1,545,949 | 11,363 | 8,388,608 | 33,351,471,104 |
| 14 bits | 511 | 1,501,450 | 11,715 | 16,777,216 | 32,421,990,016 |

All three layouts passed the Linux arithmetic controls. With 18-bit limbs,
the signed Taproot and archived P2WPKH proof regressions also passed on
BN254 and BW6-761. The 24-bit trial halved the domain and increased the
encoded point projection from 30.55 GiB to 31.06 GiB. The change to 24
bits was reverted. The 14-bit layout checks 266 low bits in blocks of
224 and 42 on BN254, with the 224-bit block on BW6-761. Its carry
bounds hold over the full supported coefficient weight range. The
encoded points project 30.20 GiB before adding the ciphertext header
and payout. The necessary Praxis parameter bounds and the 10 GiB
target remain open.
[18-bit layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46600432599/job/142480011537) ·
[18-bit archived-proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46600432960) ·
[24-bit trial](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46600588409/job/142480534350) ·
[14-bit layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46601023376/job/142481984579) ·
[14-bit archived-proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46601047222)

The 11-bit trial met the arithmetic bounds. Its SP1 layout used
1,495,618 Boolean coordinates and projected 32,296,375,104 encoded point
bytes (30.08 GiB). The template counts attribute 379,456 private bits
to the 44 doubling steps and 309,414 to the 21 doubling-and-addition
steps. The signed Taproot regression for the original Proof B verifier
required a `2^29` evaluation domain at its largest tested product budget.
BN254 supports up to `2^28`. The 11-bit change was reverted so the
original Proof B layout continues to fit the field.
[11-bit SP1 measurement and template counts](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46601726584/job/142484370376) ·
[Original Proof B domain failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46601728173/job/142484377289)

#### Shared canonical G2 inputs

The scaled base, its negation and the intercept scale have canonical
representations checked once by the scaling and negation stages. Every
line step checks its output point for the following step. The linked
consumers use those same wires and retain their packing widths.
Standalone checks still enforce canonical inputs locally.

At 14-bit limbs, the G2 line stages now use 249,202 private Boolean
coordinates, down from 262,578. The selected layout has 1,488,074 total
Boolean coordinates, 10,879 constraints and a 16,777,216-point domain.
It projects 32,133,885,568 bytes (29.93 GiB) of points before the header
and payout. The 44 doubling stages account for 384,032 of the 708,332
private Miller coordinates. The 21 doubling-and-addition stages account
for 313,152. The 10 GiB ciphertext and the required Praxis numeric
bounds remain open.
[14-bit layout and template counts](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46602321942/job/142486399959) ·
[Archived-proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46602322040)

#### Shared fixed-line scales

The circuit derives seven shifted residues `2^(32*i) * scale mod p`
for each fixed-line scale and shares them across the loop. It binds the
eight 32-bit digits of each coefficient to the verifying key. Reduction
then checks a weighted sum of eight 254-bit residues, with an optional
addend of one, using a 36-bit quotient. BW6-761 covers the integer bound
with its scalar equation. BN254 checks an additional 56 low bits with
a 37-bit signed carry. Their combined modulus exceeds the integer
discrepancy bound. The normalization controls reject a changed shifted
residue before the subsequent line equations use it.

The selected layout now uses 1,468,235 Boolean coordinates, 10,949
constraints and a 16,777,216-point evaluation domain. The shared table
adds 8,890 bits and the Miller steps use 31,284 fewer private bits.
The encoded point projection is 31,706,575,136 bytes (29.53 GiB) before
the header and payout. The signed Taproot and archived P2WPKH proof
regressions passed on BN254 and BW6-761. The 10 GiB ciphertext and
its Praxis numeric bounds remain open.
[Layout and template counts](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46603300021/job/142489652464) ·
[Archived-proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46603299680) ·
[Maximum input and remainder controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46603900405)

The shared-permit retry verified the same guest statement and rejected
the changed commitment opening. It reached the 11 GiB memory cap about
870 seconds into compressed proof generation. The next standard-runner
attempt uses the smaller of 13 GiB and measured available memory less
a 2 GiB margin for its proving cap. It keeps the same statement, guest
and one common proving permit. The build stage still uses 11 GiB.
[Shared-permit memory failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46599520449/job/142476932438) ·
[Measured-headroom retry](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46603900565)

The measured-headroom run repeated the exact 7,426,519-cycle statement
and rejected the changed commitment opening. Compression ran for
1,092 seconds before the service reported `oom-kill` at its
13,465,640,960-byte cap (12.54 GiB). The accepted-release witness was
retained. The run produced no compressed SP1 proof.

The next hosted run uses smaller executor allocations, smaller core
shards, a one-slot global memory buffer and two malloc arenas. It keeps
the same guest ELF, recursion keys, intermediate verification and
shared proving permit. A 30-second cgroup sample reports current and
peak memory plus anonymous, file, kernel and shared memory. The
service retains the two-GiB host memory margin.
[Measured-headroom result](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46603900565/job/142491692313) ·
[Instrumented trace profile](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46609276255/job/142510026099) ·
[Pinned SP1 executor options](https://github.com/succinctlabs/sp1/blob/d454975ac7c1126097e36eceda9bce2cb9899da4/crates/core/executor/src/opts.rs#L25-L96)

The staged SP1 wrapper accepts a compressed proof from a successful,
source-pinned workflow attempt. It checks the workflow and job, the
artifact's creation window, the archive digest and the proof digest.
The SP1 light verifier binds the compressed proof to the pinned guest
and the exact release journal before the local shrink and Groth16
workers run. The verifier checks the 356-byte output against the same
journal and verifying key before the independent Go check. Installation
requires the exact SHA-256 of the streamed circuit archive.
[Circuit archive audit](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46610067656/job/142512705928) ·
[Linux host build and guest execution](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46612144086) ·
[Pinned local shrink API](https://github.com/succinctlabs/sp1/blob/d454975ac7c1126097e36eceda9bce2cb9899da4/crates/prover/src/worker/node/full/mod.rs#L250-L307)

The first circuit audit reached its 21-minute transfer limit and
exited with status 124 before producing a complete manifest. The
next audit allows 45 minutes and reports compressed bytes received
every 256 MiB. It streams the same source and writes only the verified
manifest to the job summary.
[Initial transfer deadline](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46610067656/job/142512705928) ·
[Instrumented circuit archive audit](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46613861583/job/142525723301)

The instrumented audit read all 6,211,807,514 compressed bytes and
matched the 492-byte key to the pinned SP1 verifier. The archive
SHA-256 is `18beebb6cd0cc9b4d4a240ee4f49511da6c2a7e51724bad4232de538a9147810`.
The installer pins that digest and the measured size and SHA-256 of
each required file. It checks for 8,412,162,107 bytes (7.83 GiB) above
the 10 GiB free-space floor before writing the four files. The
archive itself is streamed directly from the release source.
[Successful archive manifest](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46613861583/job/142525723301) ·
[Installer pins](https://github.com/edgepillar/zenon-btc-vault/commit/3003d34)

The instrumented compression run again verified the registered
statement and rejected the changed opening. It logged completion of
the first core shard and entered the normalizer. In its last sample,
anonymous memory accounted for 13,406,502,912 of 13,472,362,496
charged bytes. File-backed memory accounted for 42,496,000 bytes.
The service was killed at 13,521,924,096 bytes (12.59 GiB) about 561
seconds after compression began. The run produced no compressed proof.

The next compression attempt keeps the same trace profile, physical
memory cap policy and proof checks. It admits up to 8 GiB of measured
swap with a 1 GiB reserve. The existing hosted swap helper enforces
disk headroom before any allocation. The service samples physical
memory and swap separately.
[Memory breakdown and failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46609276255/job/142510026099) ·
[Bounded-swap compression attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46612853818)

The bounded-swap service completed 38 logged normalizations before the
70-minute deadline and exited with status 124. Peak cgroup memory was
12,106,211,328 bytes and the final sample showed 3,729,195,008 bytes of
swap. The run ended during normalization without a compressed proof.
The next run allows 165 minutes for compression with the same bounded
swap profile and verification controls.
[Compression deadline and telemetry](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46612853818/job/142522243564)

#### Fused fixed-line product equality

When a Miller transition compares two products, the last fixed line pair
can enter the product as a linear form in the shared shifted scales.
Its unreduced coordinates are below `2^289`. The other operands of the
comparison use 254-bit bounds. The scalar equation and two 154-bit carry
blocks check the signed product difference using a biased 299-bit
quotient. The arithmetic test uses the largest supported aggregate
coefficient weight and rejects a changed modular result on both fields.

The first trial supplied the fixed coefficient digits as circuit inputs.
The Boolean lowering retained intermediates for those products. Despite
passing the arithmetic tests, that layout projected 213,938,569,824
encoded point bytes. A paired stage now compiles the verified key's line
digits as literals. Its shifted scales remain bound to the same
normalization and the final accumulator controls use its own compiled
tail relation.

With literal coefficients, the compact SP1 layout uses 1,427,007 Boolean
coordinates, 10,509 constraints and a 16,777,216-point evaluation domain.
The private Miller stage count fell from 677,048 to 635,820 bits.
The encoded points project 30,818,568,992 bytes (28.70 GiB) before the
header and payout. The projected size and necessary Praxis bounds remain
open against the 10 GiB target.
[First fusion trial](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46604744971/job/142494569830) ·
[Literal coefficient measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46605353846/job/142496628229) ·
[Archived-proof regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46605354167)

#### Twelve-bit limb comparison

The twelve-bit trial used 216- and 48-bit low carry blocks on BN254.
Both scalar fields passed the bounded arithmetic controls. The SP1
layout used 1,420,265 Boolean coordinates and 10,641 constraints in the
same `2^24` domain. Its encoded points project 30,673,353,664 bytes
(28.57 GiB) before the header and payout. The necessary Praxis
parameter bounds remain unmet.

The archived P2WPKH profile passed. The archived signed Taproot profile
required a `2^29` domain at the 256-product budget, above the BN254
scalar field's `2^28` limit. The fourteen-bit encoding fits that
profile at the same budget and remains the baseline. The twelve-bit
trial was reverted.
[Twelve-bit SP1 layout and arithmetic](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46606401254/job/142500183743) ·
[Archived signed Taproot regression](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46606406286/job/142500202868) ·
[Archived P2WPKH regression](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46606406286/job/142500203021)

#### Fixed lines in compact Miller doubling

Compiling each fixed line into the compact two-pair Groth16 doubling
stage produced the same 1,427,007 Boolean coordinates, 10,509
constraints and 30,818,568,992 projected point bytes as binding its
digits during linking. Both archived Proof B profiles passed. The
shared doubling template remains the baseline.
[Literal doubling measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46607439083/job/142503731098) ·
[Archived Proof B profiles](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46607443744)

The baseline's compact two-pair relation passed the retained quadratic
rows for a 177,386-byte witness from a pairing-cancellation fixture.
Changing one bit in a linked Miller accumulator caused row 9,937 to
reject the packed witness. The fixture uses generator multiples.
Verification with a Groth16 wrapper of the registered proof remains
pending.
[Compact Miller witness control](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46608149184/job/142506148924)

At Table 4's 4,608 forms, the leg counts must satisfy
`K1*K2 = 2,304`. Proposition 5.7 gives
`32*(2*K1+1) + 64*12*K2` encoded bytes per witness coordinate.
Enumerating the integer factor pairs gives a minimum of 21,536 bytes
at both `(192, 12)` and `(144, 16)`. Coordinate records alone
therefore occupy at least 28.62 GiB at the baseline size. With these
forms and point encodings, the 10 GiB budget permits at most 498,578
Boolean coordinates before accounting for auxiliary points, the
header and the payout. The measured relation needs a reduction of
at least 65.06% under this profile.
[Praxis v1, Proposition 5.7 and Table 4](https://arxiv.org/pdf/2611.28552v1#page=33)

The BN254 storage envelope also allows the form count to vary while
keeping the degree-64 ring and the 1,427,007-bit SP1 layout above. The
coordinate byte bound excludes more than 570 forms. Among the layouts
passing the dimension and encoded-point checks, the largest has 512
forms, seven Module-SIS rows and a 64-by-4 grid. Its projected points
occupy 10,339,221,280 bytes (9.63 GiB). The existing relation exceeds
the independent 1,255,991-bit necessary condition at the 100-bit
target. Admissibility still requires a smaller Boolean relation.
[Reproducible storage envelope](../research/authorization-proof/praxis_parameter_check.py) ·
[Praxis v1, Lemma B.7](https://arxiv.org/pdf/2611.28552v1#page=53)

#### Frobenius and fixed-line coefficient widths

The terminal residue and G2 Frobenius stages now combine conjugation
with the fixed coefficient product. The real and imaginary equations
account for the sign directly. The layout uses 1,422,162 Boolean
coordinates and projects 30,714,212,992 point bytes (28.60 GiB).
Both archived Proof B profiles passed.
[Frobenius layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46614613547/job/142528347036) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46614621957)

Using sixteen 16-bit digits for fixed coefficients adds 10,160
shared bits and removes 17,160 private Miller bits. The weighted
coefficient is below `2^274`, and the largest weighted product sum
is below `2^536`. The fixed linear and maximum wide-product controls
passed on both scalar fields, including the altered remainder.
The compact SP1 layout uses 1,415,832 Boolean coordinates and 10,274
constraints, and projects 30,577,871,680 point bytes (28.48 GiB)
in the same `2^24` domain. Both archived Proof B profiles passed on
BN254 and BW6-761. The 512-form grid now projects 10,258,728,768
point bytes (9.55 GiB). The relation remains 159,841 bits over the
necessary 100-bit bound. Full encryption and opening are pending.
[Sixteen-bit layout and arithmetic](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46614923003/job/142529405332) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46614928857)

#### Deriving shifted scales from a quotient and remainder

With limb radix `B = 2^14`, a shared scale now supplies one relation
`x*B^18 = p*Q + R`. The scalar congruence and the first 19 carry
columns together certify the integer equality. Shift `i` uses
`(p*(Q mod B^k) + R)/B^k` with `k=18-i`. The incoming carry at
column `k` and the higher raw columns give a linear form for this
value. The fixed verifying-key coefficients enter as literals so
their products with these forms remain linear.

Each shifted scale now carries 252 quotient bits, 254 remainder
bits and 361 carry bits. In the SP1 layout this removes 14,715
shared bits and adds 9,095 private bits. The result is 1,410,212
Boolean coordinates and 10,224 constraints in the same `2^24`
domain. Encoded points project 30,456,823,008 bytes (28.37 GiB).
The compact fixture rejected a changed accumulator, and the
field tests rejected a changed remainder and shift carry. Both
archived Proof B profiles passed on BN254 and BW6-761. The 512-form
grid projects 10,218,248,416 point bytes. The layout still exceeds
the necessary 100-bit bound by 154,221 bits.
[Shifted-scale layout and arithmetic](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46616716254/job/142535623908) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46616722283)

The seven-bit variant groups two shifted columns into each 14-bit
arithmetic limb. The wider shared basis adds 600 bits across five
scales. Its narrower reduction quotients and carries save 11,704
private Miller bits. The layout has 1,399,108 Boolean coordinates
and 10,314 constraints. It projects 30,217,654,976 point bytes
(28.14 GiB) in the same evaluation domain. The compact layout test
took 23.65 seconds on this runner, compared with 17.90 seconds for
the 14-bit shifted columns in the previous run.

The 512-form grid projects 10,138,267,328 point bytes (9.44 GiB).
The layout exceeds the necessary 100-bit bound by 143,117 witness
bits. The altered remainder, shift carry and linked accumulator
controls all passed. The original signed Taproot and archived P2WPKH
Proof B profiles passed on BN254 and BW6-761.
[Seven-bit layout and arithmetic](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46617751309/job/142539175732) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46617758318)

#### Wide fixed lines in the Miller square

The compact two-pair doubling stage keeps four fixed-line
coefficients unreduced. The six mixed coefficient reductions give
the bounded terms of the divisor. The remaining fixed-line terms
enter the square quotient directly. Each signed reduction sizes its
quotient and carries from the separate absolute weights of its
bounded and wide products. The bound test covers every weight split
through 256 on the narrower BN254 scalar field.

The compact layout removes 9,152 private Miller bits. It has
1,389,956 Boolean coordinates and 9,962 constraints in the same
`2^24` domain. Encoded points project 30,020,530,880 bytes
(27.96 GiB). The 512-form size projection is 10,072,346,304 point
bytes (9.38 GiB). The layout exceeds the necessary 100-bit bound by
133,965 Boolean coordinates. The signed Taproot and archived P2WPKH
Proof B profiles passed on BN254 and BW6-761.
[Mixed-line layout and bounds](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46619675117/job/142545813081) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46619680489)

#### BN254 ciphertext streaming

The 512-form layout generated 64,655,904 compressed bytes of quotient,
remainder and cancellation bases in 37.856 seconds. The runner hashed the
bytes as they were written and kept the digest in its log. The framed
size projection with a 35-byte payload is 10,072,346,859 bytes. The
1,389,956-coordinate relation exceeds the necessary 100-bit bound of
1,255,991 coordinates.
[Auxiliary stream measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46623248780/job/142558206663)

The full encoder produced a 12,637-byte ciphertext for a one-bit fixture.
The check read its registration and layout digests and every compressed
coordinate and auxiliary point. The BW6-761 encryption and opening fixture
also passed. Full-size BN254 output and opening with the registered Proof B
remain pending.
[BN254 encoder and BW6-761 regression](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46623999671/job/142560817509)

The BN254 reader opened the 12,637-byte fixture with its valid witness
and exact SHA-256. It rejected an invalid witness, a changed payload,
truncation and trailing bytes. The signed search recovered positive and
negative exponents across multiple intervals and refused an exponent
outside its supplied budget. The BW6-761 round trip passed on the same
revision.
[BN254 opening and BW6-761 regression](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46625938896/job/142567564178)

#### Fused G2 trajectory steps

The variable G2 trace fuses 21 doublings with their subsequent
double-add steps. The intermediate X stays local to each fused block.
The block derives the intermediate Y as the sum of products
`interceptScale*C4 - slope*X` and substitutes it into the next slope
and intercept equations. The layout removes 26,964 Boolean coordinates
and uses 1,362,992 coordinates and 9,584 constraints.
[Fused G2 layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46627798513/job/142574039899) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46627798559)

The denominator check selects a single limb. Adding the limb radix
to the signed difference puts it in the unsigned range, and the low
bits certify that the selected difference is nonzero. Variable line
intercepts use 254-bit representatives with matching modular bounds.
Both scalar fields accept an equivalent representative and reject a
changed residue or a representative outside that range.

The resulting layout uses 1,355,919 Boolean coordinates and 9,281
constraints in the same `2^24` domain. The 512-form profile produced
64,556,896 auxiliary bytes and projects 9,827,181,451 bytes (9.15 GiB)
for the complete framed ciphertext with a 35-byte payload. It exceeds
the necessary 100-bit bound by 99,928 coordinates.
[Updated layout and arithmetic controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46628179138/job/142575360003) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46628178848)

#### Signed bounds for wide Miller reductions

The wide reduction now bounds the shifted-scale limbs from the exact
base-field modulus digits. It tracks positive and negative coefficients
separately and sizes each carry from its own signed interval. BN254 checks
280 low bits alongside the scalar congruence. BW6-761 checks 154 low bits
alongside its wider scalar congruence. Their coprime moduli cover the
integer discrepancy interval. The controls reject an altered residue at
both signs of the largest tested coefficient weight.

On the retained public statement, the layout removes 13,640 coordinates
from the Miller steps and uses 1,342,279 Boolean coordinates and 9,281
constraints. It keeps the `2^24` evaluation domain. The 512-form layout
produced 64,517,216 auxiliary bytes. Its complete framing with a 35-byte
payload projects 9,728,933,771 bytes (9.06 GiB). The necessary 100-bit
bound is still exceeded by 86,288 Boolean coordinates.
[Updated layout and arithmetic controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46629707540/job/142580707163) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46629707495)

#### Ordinary product sums and the refined inverse-theorem bound

Ordinary and wide product sums share the signed carry checks and
witness computation. BN254 ordinary sums check 266 low bits. BW6-761
uses 154 low bits with its larger scalar modulus. The layout has
1,339,341 Boolean coordinates and 9,281 constraints in the same
domain. The 512-form profile emitted 64,508,672 auxiliary bytes. Its
complete ciphertext with a 35-byte payload projects 9,707,771,627
bytes (9.04 GiB).
[Size and arithmetic controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46630909341/job/142584888750) ·
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46630909195)

The earlier 1,255,991-coordinate ceiling uses a loose lower bound on
the rank-3 part of (I5). At the selected search range `g`, (I4) also
requires `P1^(b-1) > 2^201/g^2`, with `b <= floor(log2(g))`. Combining
`Gamma_1 >= Lambda_2*P1` with the rank-1 condition
`Lambda_1*Gamma_1 < q/2^201` gives an upper bound of 629,662 coordinates
at `g = 1,736,375,024,658,487`. The most permissive supported `uint64`
range gives a ceiling of 936,173 coordinates. These upper bounds use
rational lower bounds for the coefficients and exact integer roots.
The tracked layout exceeds both ceilings. Full admissibility still
requires the remaining conditions and concrete Module-SIS analysis.
[Lemma B.7](https://arxiv.org/pdf/2611.28552v1#page=53) ·
[Reproducible BN254 parameter check](../research/authorization-proof/praxis_parameter_check.py)

#### BN254 inverse-theorem constants and a 10 GiB design point

At the selected search range, (I2) implies `g^4*mu > xi`. Since
`xi > 1` and `mu < 2^-201`, the third-rank coefficient obeys
`Gamma_3 > g^4/(g^4 - 2^201)`. This strengthens all four lower bounds
used in the rank tests. At `g = 1,736,375,024,658,487`, the necessary
ceiling becomes 470,756 coordinates. The ceiling over supported search
ranges remains 936,173.

The parameter checker also constructs sufficient constants with
rational upper bounds for the square roots and for pi. At 470,755
coordinates and `2^23` row points, it finds a 4,992-form grid with 77
Module-SIS rows, 7,356 columns and a 192-by-13 factor grid. It passes
the numerical (P1)–(P5) checks, with a projected 10,585,525,451-byte
frame for a 35-byte payload. The same construction fails (I5)'s
rank-one condition at 470,756 coordinates. This design point needs
a verifier of the stated size and concrete Module-SIS qualification.

The retained Proof B wrapper uses 1,339,341 coordinates and fails
(I5). Reaching the design point requires removing 868,586 coordinates.
Dropping the Miller and variable G2 private allocations in their
entirety would still leave 510,079 coordinates. The next arithmetic
design needs to account for the shared accumulator and G2 trajectories
as well as for the private reductions.
[Praxis v1, Theorem 5.9 and Lemma B.7](https://arxiv.org/pdf/2611.28552v1) ·
[Reproducible parameter check](../research/authorization-proof/praxis_parameter_check.py)


At `daa9ed8d904325d38c7c274ed711ecebdbe279c2`, the counts assigned
424,545 shared coordinates to the following inputs.

| Shared inputs | Boolean coordinates |
| --- | ---: |
| Miller accumulators | 204,216 |
| Intermediate Miller squares | 64,008 |
| G2 point states | 47,752 |
| G2 line evaluations | 89,408 |
| Remaining shared inputs | 19,161 |

The CLI and arithmetic checker agreed on the 470,756-coordinate
ceiling. The public statement digest and ciphertext projection kept
their original values at this revision.
[Retained statement and shared widths](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46634812858/job/142598409513)

#### BN254 unstructured SIS reference

The pinned lattice estimator used the MATZOV cost with a geometric
series assumption for flat SIS at the emitted norm bound. This
is a reference model for the structured Module-SIS parameters.
The largest grid under the 10 GiB budget was used for each input.

| Witness coordinates | Search range | Module-SIS rows | Projected frame bytes | Reference log2 operations |
| --- | ---: | ---: | ---: | ---: |
| 391,693 | 1,736,375,024,658,487 | 103 | 10,134,294,571 | 154.327–154.333 |
| 470,755 | 1,736,375,024,658,487 | 77 | 10,585,525,451 | 112.722 |
| 591,053 | 2,251,799,813,685,248 | 47 | 10,383,915,915 | 69.977 |

The third profile returned finite results at column caps 12,288
and 16,384. The 32,768-column sample returned no finite estimate.
The two finite results fall below the research target, so the
470,755-coordinate profile remains the design point.
[Reference estimates and bounded samples](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46635720819/job/142601569637)


#### Folded radix powers in base-field product equalities

For radix `B=2^14`, replace each monomial coefficient `B^(i+j)`
by its centered residue modulo the BN254 base-field prime `p`.
The resulting signed integer sum has magnitude below `2^m*p`,
with `m` computed from the digit count and total absolute weight.
Its quotient by `p` uses at most 45 bits at weight 256. A second
congruence modulo `2^(m+2)` adds at most 47 carry bits. Its equation
fits strictly within the scalar field modulus. The moduli are
coprime and their product exceeds the discrepancy bound, so the
two checks establish exact divisibility. Grouping each row of the
radix-power matrix into one linear form keeps one variable product
per left limb and right linear form.

At `09cd44b566ad29498192adac04abe6edee0d705f`, ordinary bounded
zero-remainder equalities on BN254 use the folded powers. The
maximum-weight fixture accepted both signs and rejected both altered
remainders. The retained public statement layout contains 1,223,869
coordinates and 8,757 constraints, with the same `2^24` evaluation
domain. It removes 115,472 private coordinates from the previous
layout. The 512-form run streamed 64,172,736 auxiliary bytes and
projects 8,876,037,291 bytes for the complete frame with a 35-byte
payload. The layout still exceeds the required coordinate limit.
[Layout and arithmetic controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46636102174/job/142602895472)
The archived P2WPKH and signed Taproot Proof B profiles passed
their linked verifier checks over BN254 and BW6-761.
[Archived Proof B regressions](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46636134900)


#### Folded sums with wide operands and nonzero remainders

The BN254 reducer folds all ordinary and wide product sums. The
absolute digit-product bound adds the ordinary and wide weights
using their separate limb maxima. The signed quotient interval
covers subtraction of a 254-bit remainder. The low equality keeps
the same low remainder columns in the circuit and the hint, including
a possible partial last column. The wide control passed at maximum
weight, produced the expected remainder for a negative quotient and
rejected an altered output.

At `991481e32bb77a0fd42098c7d61c129447be75aa`, the public statement
for the retained Proof B uses 843,739 Boolean coordinates and 7,081
constraints. It removes another 380,130 private coordinates and
halves the domain to `2^23` points. The 512-form profile streamed
34,120,864 auxiliary bytes and projects 6,109,049,419 bytes for the
complete frame with a 35-byte payload. The 470,755-coordinate design
point remains 372,984 coordinates away. Its size projection for the
smaller row domain is 10,556,579,403 bytes. Its Module-SIS parameters
remain the same because its grid and norm bound are the same.
[Wide reduction controls and measured layout](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46637535075/job/142607889005)
The archived P2WPKH and signed Taproot Proof B profiles also passed
the linked relations over BN254 and BW6-761.
[Retained Proof B controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46637547900)


#### Folding verifying-key line coefficients

For a fixed line coefficient `c` and a proof-dependent scale `s`,
a product with `c*s` uses centered radix weights
`c*B^(i+j) mod p`. The scale and the other operand still use regular
bounded digits. Thus the same signed quotient and carry bounds apply
without the wider digits of an unreduced fixed-line evaluation.
The compiler groups the right linear forms before multiplying by each
left digit. The signed arithmetic and the Boolean rows check the
same pairing factor from the pinned verification key.

At `70da1ee51baf6a263eee94b170ecccf713371ee0`, the SP1 statement
uses 797,620 Boolean coordinates. The change removes 41,184 private
Miller coordinates and 4,935 shared scale coordinates. The 512-form
profile projects 5,776,858,443 bytes including the 35-byte payload.
It streamed 33,986,688 auxiliary bytes. Its program key, release
instance and Proof B verifying-key digest match the previous test.
The packed fixture rejected an altered accumulator.
[SP1 layout and linked Miller controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46640213794/job/142617107417)

The retained Taproot and P2WPKH Proof B profiles passed their linked
verifier tests over BN254 and BW6-761.
[Retained Proof B controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46640228129)

#### Alternating Miller ratio coordinates

Write a projective pair as `A+B*w` with `w^2=eta`. For a normalized
line `1+v*w`, the ratio `t=A/B` followed by `c=B'/A'`
satisfies `c*(t+eta*v)=1+t*v`. In the reverse direction, `t=B/A`
followed by `c=A'/B'` satisfies `c*(t+v)=1+eta*t*v`.
These equations apply when the selected denominator is nonzero.
They are cubic in the witness when `v` is variable, so a quadratic
encoding would also need a checked intermediate product.

With separate normalized line multiplications, each of the 44
zero-digit rounds needs three six-coefficient outputs, the square
and two line products. This equals the current twelve-coefficient
accumulator plus six paired-line remainders. Each of the 21
nonzero-digit rounds would use 36 coefficients for its square,
residue multiplication and four line products. The existing
representation uses 30 for the square intermediate, result and
variable paired-line remainders. The alternating chart therefore adds
126 field words, or 32,004 Boolean coordinates, on those rounds alone.
This comparison counts field representatives and leaves the chart
conditions and modular carries to a complete encoding.


#### Signed bounds for each folded product sum

The BN254 reducer combines each literal operand, fixed coefficient and
signed weight in the centered radix powers. Equal operand pairs share
one multiplier modulo the base-field prime. The quotient interval is
derived from the actual coefficient signs and per-column digit bounds.
The low congruence uses centered coefficients and an independent signed
carry interval. Both intervals include all values introduced by rounding
their widths to whole bits. The compiler checks that the low equality
cannot wrap in the scalar field.

At `4b5c1482e79c4663a3b3ae43a88701ee292d2012`, the retained release
statement uses 775,008 coordinates. The change removes 14,426 private
Miller coordinates, 6,188 private G2 line coordinates and 1,998 other
private coordinates. With 512 forms and a 35-byte payout, the layout
streamed 33,920,896 auxiliary bytes and projects a 5,613,986,251-byte
frame. The shared budget stays at 419,610 coordinates. The literal
cancellation, wide products and changed accumulator controls passed.
[Layout and arithmetic evidence](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46641709441/job/142622299171)

The retained Taproot and P2WPKH Proof B profiles passed their linked
verifier tests over BN254 and BW6-761.
[Retained Proof B controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46641725389)

The follow-up measurement traced folded hint outputs through the
Boolean aliases and counted each retained coordinate once per block.

| Private coordinates | Count |
| --- | ---: |
| Folded remainders | 143,256 |
| Folded quotients | 81,187 |
| Folded carries | 82,001 |
| Other private coordinates | 48,954 |

The measured draft would still have 611,820 coordinates if it omitted
every quotient and carry coordinate. Reaching 470,755 needs reductions
in the field representatives and shared trace as well as the reductions
themselves.
[Hint output accounting](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46642561782/job/142625248739)

#### Verified compressed SP1 proof for the retained release

Run `46626625232`, attempt 1, at
`85435acab6a1742d2ae2e45f29d30a065fc46477` produced and verified
a 1,272,633-byte compressed proof for the registered Proof B and
its 64-byte journal. It used the pinned guest ELF at SHA-256
`64c801e35e2e0d044b6875f6a58a4fe945d4c8c7ed3b15bf6c950f3c2d67b1a9`.
The compression phase reported 4,830.30 seconds, 12,120,656 KiB peak
RSS and exit status 0. Artifact `15484957526` carries the envelope at
SHA-256 `4d5000fc839b4893ab21ffa4be6ad30aa665cef79da014d0ed6cfd4e1b96fd1c`.
The wrap job accepted the attempt, source and envelope digest pins
during artifact selection.
[Compressed proof result](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46626625232/job/142569955208) ·
[Artifact selection for the wrap](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46641776600/job/142622536451)

The wrap attempt verified the archived proof and its 64-byte journal,
then reached the 70-minute process limit with exit code 124. Its peak
cgroup allocation was 12,526,415,872 bytes. Late samples held about
12.5 GB of anonymous memory, above the soft memory threshold and
below the hard limit. The attempt published no outer proof. The next
attempt reuses the compressed artifact, has a 165-minute cap and
sets the wrap soft threshold to the hard limit. The host memory reserve,
hard limit and circuit installation disk reserve still apply. It records
the worker phases, CPU use, memory throttling and OOM counters.
[Wrap timeout and cgroup samples](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46641776600/job/142622536451)

The next attempt verified the same archived proof, reached
`SHRINK_WRAP_START` and was killed at the 13,590,323,200-byte cgroup
memory limit. It produced no native Groth16 proof. The opt-in recovery
reuses that archive. It measures disk headroom after the 8,412,162,107-byte
circuit installation, reserves 12 GiB of free disk and 1 GiB of system
swap, and caps the wrapper's swap at 8 GiB. The 2 GiB host memory margin
and the 165-minute wrap deadline still apply.
[Shrink-wrap memory failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46655889624/job/142672119531)

The first swap-enabled attempt stopped at the guest build digest
check before allocating swap. Cargo selected `byteorder` 1.5.1,
while the earlier matching build compiled 1.5.0. The recovery
selects 1.5.0 before checking the original lockfile and ELF digests.
[Guest digest refusal](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46662093364/job/142694134462)

The restored guest reproduced both digests at
`6458bbad546a6fa39a09335869a56a4ca738da73`. With bounded swap,
shrink wrap completed in 1,437.945 seconds. The Gnark container
then read the R1CS and proving key and solved 15,972,262 constraints.
The Docker command failed after the solver stage, and the runner
returned status 101 without an outer proof. The log does not record
the container's exit status or OOM classification. The shrink-only
lane now retains the verified recursion proof, limited to 16 MiB,
for an independent Gnark proving service.
[Completed shrink wrap and Gnark failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46663282609/job/142698329915)

`release-sp1-groth16-resume` accepts a pinned shrink-wrap archive and
checks its public inputs against the selected release journal. It
builds the Groth16 witness without starting the SP1 recursion workers.
The pinned Gnark image has its own memory and swap budget. The job
records the container state, exit code and OOM flag before removing
the container. The native verifier checks the encoded proof against
the registered program and journal before it is written for upload.

Run `46680919057`, attempt 1, at
`3695fe1ee6c310ea3f2dfe7f487bbbc7d8d5871a` loaded shrink-wrap artifact
`15504363456` from run `46672909933`. Gnark produced the proof in
193.654 seconds. The container reported exit status 0 and
`OOMKilled=false`. The native verifier accepted the 356-byte proof
with SHA-256
`50dd1922defb91978e9e5d199f436cf6ebcf37343bdf183260eab8bc0eb0826c`.
Artifact `15506631402` retains those bytes. The independent Go
verifier checked the same proof and verified the packed witness
across 5,419 quadratic rows at 654,480 coordinates. Its packed
81,810-byte witness bound to statement
`d77d030add2fe23bf90b3df1027f82fcacb0aa45762280aa9e14371ab08bf76b`.
[Native proof and packed-row verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46680919057/job/142761722360)

The layout workflow can replay an archived native Groth16 result with
`sp1_outer_source`. The selector pins the producing attempt, revision,
archive and exact 356-byte proof. The producing SP1 step must have
succeeded. A later Boolean check can fail while the native artifact
remains available for a separate replay. Replay rechecks the native
statement and the packed equations at the selected layout revision.

#### Terminal Frobenius line incidence

The last two Miller factors use the lines through the Frobenius
additions. The first line gives the intermediate point's Y as a
linear combination of field products. The second line must pass
through that point and the second addend, with distinct X coordinates.
The terminal point has no consumer in the Miller verifier.

At `3e01a231556710222fdacbd5a6d6003348cb7999` the SP1 layout uses
772,808 coordinates, down by 1,184 private and 1,016 shared coordinates.
The 512-form profile streamed 33,914,496 auxiliary bytes and projects
a 5,598,139,851-byte frame with a 35-byte payout. The fixed search
range still gives a necessary limit of 470,756 coordinates for the
100-bit profile. This run exercised the public layout and the compact
Miller fixture.
[SP1 layout and arithmetic result](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46644692895/job/142632713980)

#### Affine denominators from the signed Miller schedule

The linked circuit anchors the starting point `Q` to the finite BN254
twist. Its full group order `r*(2*p-r)` is odd, so every finite point
has nonzero Y and a finite double. At a nonzero digit `d`, the loop
adds `P=[n]Q` to `[d]Q`, then adds `P` to the result. The compiler
checks that `n-d`, `n+d` and `2*n+d` are units modulo the full twist
order at every such digit. The intermediate points therefore have
distinct X where the affine formulas require it. This argument uses
the full twist order before the separate prime-order subgroup check.
The Frobenius tail checks both denominators in the circuit.
[BN254 twist order, Example 1](https://eprint.iacr.org/2022/352)

At `3e71cdd008138cd094dba3106723965be6d69cab` the SP1 layout uses
761,214 coordinates. Removing repeated denominator checks and
canonical comparisons saves 11,594 private G2 coordinates. The
512-form layout streamed 33,880,768 auxiliary bytes and projects
5,514,629,323 bytes for the complete ciphertext with a 35-byte
payload. The necessary 100-bit witness limit stays at 470,756.
[SP1 layout and arithmetic result](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46646785682/job/142640059028)

#### Carrying G2 X coordinates and checked lines

The main G2 Miller schedule carries X and the preceding line. If that
line has slope `m` and intercept `d`, the next point's Y is `d-m*X`.
For the original intercept scale `K`, choose `e` in Fp2 with `e²*K=1`.
Scaling the twist coordinates by `(e²,e³)` makes the geometric
intercept the C4 coefficient of the evaluated factor with lead `e`.
The stage at each endpoint binds the rescaled trace to the original
one. The Frobenius tail uses the original scale.

The tangent equation and the X update reduce to
`2*m*d = X²+2*X*Xnext`. A double-add uses incidence at both points
of each line. Each variable pair in a nonzero digit divides by `e`
so its odd powers stay sums of input coefficients. Multiplying or
dividing a Miller factor by `e` preserves its class modulo Fp6.

At `425481089c45e6085f9de7c2d6ad7cd94cb4320f` the layout uses
733,092 coordinates, down by 28,122. It saves 21,188 private G2
coordinates and 9,144 shared coordinates, with 2,210 additional
private coordinates elsewhere. The 512-form layout streamed
33,798,976 auxiliary bytes and projects 5,312,069,131 bytes for
the complete 35-byte-payload ciphertext. The real- and imaginary-axis
fixtures verified the packed rows and rejected a changed accumulator.
The necessary 100-bit witness limit remains 470,756.
[SP1 layout and compact Miller fixtures](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46648969406/job/142647682747)

#### Folded Miller residue and shared signed factors

In the quotient by Fp6*, conjugation inverts the class of a nonzero
Fp12 element. Positive and negative digits now share the residue
input `I`. The two cases divide by its conjugate and by `I`,
respectively. The terminal equation constrains `I` to be nonzero.

If `A` is the terminal accumulator and `F` is the fixed Miller value,
the final equation is `A*(I*Frob²(I))^p = C*F^-1*Frob²(I)`, with
`C` in Fp6*. The two sides fold the Frobenius maps and fixed
multiplication into the product coefficients. The fixed pairing
contribution and both signs use the same residue exponent as before.
[On Proving Pairings, Section 4](https://eprint.iacr.org/2024/640)

At `574a77a045c5a051a00cbccc8aae144de871c5a3`, the public layout
uses 714,635 coordinates. It saves 6,096 shared and 12,361 private
coordinates. The remaining folded quotient and carry counts are
77,673 and 78,369. At 512 forms the layout streamed 33,745,280
auxiliary bytes and projects a 5,179,125,035-byte ciphertext
with a 35-byte payload. The two compact fixtures used fixed
Miller values outside Fp6, proved the packed equations and
rejected an altered accumulator.
[SP1 layout and arithmetic controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46651281184/job/142655844870)

#### Eight-bit Miller reduction digits

The SP1 Miller reductions repartition the checked input bits into
eight-bit digits. Shared witnesses retain their existing 14-bit limbs.
Each internal digit has an equality to its Boolean recomposition.
The compiler uses the digit wire in multiplication rows and the
Boolean lowering substitutes its bits. Batched sums avoid repeatedly
compiling partial linear expressions. The first trial reached the
four-minute plan deadline after passing the arithmetic controls.
[First eight-bit trial](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46653328827/job/142663060897)

With batched sums and inline digit expressions the plan took 87.23
seconds and peaked at 8,944,992 KiB. It produced the same coordinate
count and size projection as the separate digit wires.
[Batched inline digit comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46654497443/job/142667181218)

At `aac933aff8d284af41b11bc310becee6fc70a028` the plan finished in
32.61 seconds at 2,018,992 KiB peak RSS. The layout uses 684,947
coordinates and saves 14,786 quotient and 14,902 carry coordinates.
The product budget is 1,023, with 8,388,608 row points and a
16,777,216-point evaluation domain. The 512-form profile streamed
62,637,728 auxiliary bytes and projects 4,994,263,883 bytes for the
complete 35-byte-payload ciphertext. Both compact Miller fixtures
passed, as did the maximum representative and changed remainder
controls. The necessary 100-bit witness limit remains 470,756.
[Packed-digit layout and tests](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46655302789/job/142670019224)

#### Reusing BN254 point multiplication tables

The BN254 ciphertext writer now precomputes signed windows of both
generators once per stream. Each subsequent batch uses mixed additions
and a batch conversion to affine coordinates. The table lookups depend
on the scalar digits.

At `077275b64c44c269920edccd942148c4a3b1deec`, the compressed encodings
matched gnark-crypto for 4,096 scalars in both groups. The input set
included zero, `r-1`, each single-bit scalar and deterministic samples.
Table construction took 48 ms. The two-group batches took 200 ms with
the reference path and 26 ms with the retained tables. The 12,637-byte
fixture opened with its valid witness and refused the altered payload.
The auxiliary stream for the same compact layout took 4.339 seconds,
compared with 44.336 seconds on the previous writer.
[BN254 encoding and stream controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46658130700/job/142680055467)

#### Five-bit Miller and four-bit G2 reduction digits

The smaller G2 equations can use four-bit digits within the product
budget. The Miller equations use five-bit digits. The first trial at
`a09b11ec3f3aaaeeef3ecc42fc4ebaa2579921fb` saved 31,483 quotient and
carry coordinates but added 55,880 other private coordinates. It used
709,344 coordinates in total. The G2 compiler's linear sum compression
introduced extra field words. The next revision keeps the products in
their original quadratic rows, as the compact Miller compiler does.
[Initial five- and four-bit trial](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46657414084/job/142677503111)

At `f10e4fe98a52f13c3297c495ca2c8594e368f0e2`, the revised G2
layout and both Miller fixtures passed. The plan took 60.88 seconds at
4,197,864 KiB peak RSS. It used 654,480 witness coordinates, 30,467
fewer than the eight-bit layout, with a 4,774,812,875-byte ciphertext
projection for a 35-byte payload. The refitted 100-bit parameter screen
still requires at most 470,756 coordinates at the tested row count and
Gaussian parameter, leaving a gap of 183,724 coordinates.
[Revised G2 layout and arithmetic controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46659628830/job/142685359090)

The first four-bit Miller trial at
`a4c174aa60acb54e8944fcda27b739ec605001ee` passed the arithmetic
controls and stopped when the 1,023-product ciphertext plan refused
the resulting domain or chunk layout. The plan process took 90.22
seconds and peaked at 5,247,504 KiB. Five-bit Miller digits remain
the measured profile. The follow-up comparison found 79,117,142
coordinates at the 1,023-product budget. At 2,047 products, the
four-bit layout passed both Miller fixtures and used 649,430
coordinates and 16,777,216 row points. This saves 5,050 coordinates
and doubles row points. The seven-row stream would take 4,796,395,819
bytes at the same payload length, about 21.6 MB above the measured
five-bit stream. The four-bit configuration remains a comparison.
[Four-bit trial and plan refusal](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46666181098/job/142708642588) ·
[Product budget comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46667542123/job/142713526267)

The parameter checker takes the row coset size explicitly. The active
SP1 layout uses 1,024. The archived unstructured SIS reference jobs
pin 512 so their parameters remain reproducible.

#### Complete BN254 ciphertext size measurement

The size job streamed 4,774,812,875 bytes (4.45 GiB) in 575.685
seconds for the 35-byte public fixture at
`f10e4fe98a52f13c3297c495ca2c8594e368f0e2`. The stream's SHA-256 was
`9219c38236b8287f9c7a6db271a3163881cdc7c55a85108c946e093e43e5a737`.
The count matched the plan and stayed below the 10 GiB limit. Peak
process RSS was 6,854,160 KiB. The job used a byte counter and digest
sink, with zero uploaded artifacts. The earlier layout at
`58f0c71e7de520e8c22d1502bd60c1b6eaa5e609` streamed 5,514,629,323 bytes
in 4,863.935 seconds. The two runs differ in circuit layout and
writer implementation.
[Measured 4.45 GiB stream](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46659928456/job/142686408601) ·
[Earlier complete stream](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46647666284/job/142643120904)

At the same 654,480 coordinates, search ranges `2^52` and `2^64-2`
pass the numerical extraction checks for the largest grid that fits
under 10 GiB. This candidate has 2,496 forms, 38 Module-SIS rows and
a projected 10,481,957,579-byte frame. At 8,192, 12,288 and 16,384
sampled columns, the MATZOV/GSA flat SIS reference returned
`log2(operations) = 58.408` for `2^52` and `66.822` for `2^64-2`.
Both estimates fall below the 100-bit research screen. A concrete
Module-SIS analysis still applies to a candidate that clears the screen.
The active writer uses the 1,736,375,024,658,487 search range and the
seven-row layout measured above.
[Denser-grid reference comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46662509377/job/142695597450)

The intermediate sweep fixes the search range at `2^52`, uses
8,388,608 row points and a 1,024-point coset, and selects the largest
grid within the 10 GiB frame budget. The table uses the same 35-byte
payload and the pinned MATZOV/GSA flat SIS model with 12,288 and
16,384 sampled columns.

| Witness coordinates | Module-SIS rows | Projected frame bytes | Reference log2 operations |
| ---: | ---: | ---: | ---: |
| 480,000 | 71 | 10,421,104,651 | 105.568–105.588 |
| 500,000 | 63 | 10,337,163,595 | 93.889–95.307 |
| 520,000 | 57 | 10,346,061,195 | 85.093–87.574 |

The initial 480,000-coordinate run returned a finite estimate for
16,384 columns and no finite estimate at 32,768 columns. The separate
sweep succeeded at both selected caps. The 480,000-coordinate candidate
would require 174,480 fewer coordinates than the active verifier.
Its search range is about 2.59 times the active range. Complete
opening costs and structured Module-SIS hardness remain unestablished
for that candidate.
[Initial cap result](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46683721953/job/142771807519) ·
[Intermediate coordinate sweep](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46685439252/job/142778020361)

At the separate query caps of Corollary 5.10, the adversary and oracle
terms of Proposition B.15 total approximately `2^107.768` operations
for ring degree 64 and an adversary budget of `2^100`. The parameter
checker reports those terms before the fixed setup and lifting costs.
The 480,000-coordinate reference estimates fall short of that budget.
The 470,755-coordinate profile remains the design point at the active
search range. Its flat SIS reference still needs a structured hardness
analysis and a complete reduction budget.
[Praxis v1, Section 6.2 and Proposition B.15](https://arxiv.org/pdf/2611.28552v1#page=35)

The opt-in `release-sp1-ciphertext-open` workflow stages one complete
public-fixture ciphertext in private runner scratch. It checks the
10 GiB ciphertext cap and the independent 10 GiB free-space floor
before the write. The stream digest is fixed before fetching the
archived native proof. Opening verifies the proof against the
registered journal, checks the linked witness and stream bindings,
and compares the authenticated plaintext to the fixture. Search uses
one bounded baby-step table and interleaved giant-step workers.
The Linux controls passed the signed interval boundaries and bounded
ciphertext round trip with the parallel search.
The next revision uses a linear projection of the shared sign class
and a reciprocal polynomial recurrence to avoid an Fp6 multiplication
at each step. Each candidate still needs an exact target-group check.
Projected traces matched direct group multiplication for four strides,
and the signed boundary and ciphertext fixture controls passed. On
hosted Linux amd64, three runs gave median fingerprint and traversal
times of 596.0 ns per step in Fp6 and 224.9 ns in Fp. The benchmark
excludes table probes and complete ciphertext opening.
Run `46685817658`, attempt 1, at
`833d9c29796fc79349ec97828bea4af1f5b8a4db` wrote exactly
4,774,812,875 bytes in 417.918 seconds with SHA-256
`5c2710ed33dcac3da8d51654ac8699d421ecff7f22ec219a7d4d90390cf1130a`.
It then fetched the verified native SP1 proof from run `46680919057`
and opened those bytes to the original 35-byte public fixture. The
authenticated opening took 665.157 seconds and the process peaked at
9,021,480 KiB RSS. The job uploaded zero artifacts. A later hosted
release used a fresh registration and confirmed the original signed
payout in Bitcoin regtest. The 100-bit parameter gate remains open.
[Confirmed payout and independent replay](../research/zeno-validity-devnet/README.md#confirmed-original-bitcoin-regtest-payout) ·
[Complete ciphertext opening](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46685817658/job/142779404857) ·
[Parallel signed-search controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46663696809/job/142699785767) ·
[Projected search controls and benchmark](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46667542123/job/142713526267) ·
[Praxis v1, Section 5.2](https://arxiv.org/pdf/2611.28552v1#page=32)

#### Miller windows with two additional odd multiples

A signed expansion of the same `6*s+2` scalar uses 64 doublings and
12 nonzero rounds. The retained schedule uses 65 doublings and 21
nonzero rounds. Four table lines along `2Q`, `3Q`, `5Q` and `7Q`
produce the two additional odd multiples. A table entry for digit
`d` includes the Miller function for `d` and the `d`-th power of the
inverse-root factor. Entries for negative digits negate the point
and conjugate the function, which inverts its class modulo `Fp6*`.
Run `46702696338`, attempt 1, at
`17f6b01f887c2428b8a7a91c80d9e49d9f7e56ef` passed the full-twist
denominator checks and matched the endpoint and shifted Miller class
for two generator fixtures and both variable pairing terms of the
retained 356-byte SP1 proof. The comparison kept the original
Frobenius tail. The current linked relation also verified its packed
witness and refused the changed journal and mismatched payout.
[Windowed Miller and retained SP1 proof check](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46702696338/job/142840306239)

At the retained layout's widths, the main loop would remove one
12-word accumulator, nine 12-word square intermediates, one
two-word G2 X coordinate and ten four-word evaluated lines. That
accounts for 41,148 Boolean coordinates before the precomputation
and any change to private reduction wires. A linked circuit can
reuse the first two zero-digit rounds for `2Q` and `4Q` and check
`5Q = 4Q + Q` and `7Q = 5Q + 2Q` along with their corresponding
Miller factors. The net witness width and ciphertext size require
that circuit and its packed-row measurement.
[Retained layout with coordinate counts](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46680919057/job/142761722360) ·
[Pinned gnark-crypto Miller schedule](https://github.com/Consensys/gnark-crypto/blob/1b28c4e97311e794ff62652e118e446ba6239de5/ecc/bn254/pairing.go#L675) ·
[Optimal Pairings](https://eprint.iacr.org/2008/096)

The opt-in `release-sp1-window-layout` job binds the reused doubling
outputs, two odd-multiple line stages and two accumulator products to
the original proof and key. The first linked layout used the five-bit
digit format throughout and projected 13,425,203,243 bytes. The job
refused the layout before encryption. The two products of distinct
accumulators can exceed the 1,023-product row limit at that digit width.
[Five-bit layout refusal](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46707922517/job/142859118021)

With eight-bit digits in those two products, the compiled layout used
616,336 coordinates and 5,179 rows. Its 1,024-point coset and
8,388,608 row points match the retained layout. The projected frame
for the 35-byte fixture is 4,500,065,099 bytes. This reduces the public
layout by 38,144 coordinates and the projection by 274,747,776 bytes.
The first eight-bit run stopped during witness packing because the
reduction hint still required the previous digit widths. The hint
now accepts the eight-bit format and the arithmetic control tests
both signs at the maximum representative. At the current search range
the layout still exceeds the 470,755-coordinate design point.
[Compiled eight-bit layout and witness-packing refusal](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46708844962/job/142862429063)

Run `46709843807`, attempt 1, at
`0cfdbbb8d59733363042e16d43c78106eaa4d8b5` verified the same retained
356-byte SP1 proof against the windowed rows. It packed a 77,042-byte
witness and rejected changes to the reused doubling point and two
table outputs. The ciphertext for the 35-byte public fixture streamed
4,500,065,099 bytes in 577.996 seconds, with SHA-256
`d81ac613ddc84cc02255f9a8370172ce303ab3c327d6c6fa5ad0457051ab92ad`.
The job used a counter and digest sink and uploaded zero artifacts.
[Windowed proof and complete ciphertext measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46709843807/job/142866015904)

The schema 6 fixture can select this verifier with
`praxis_sp1_windowed=true`. Registration pins `praxisSp1Layout: windowed`
before sealing. Sealing, header verification, opening and retained
release replay use that registration digest. A schema 6 registration
without a layout field selects the original verifier.

Run `46724773161`, attempt 1, at
`f6593e974006dd6943c6a06f7b01977bf95ff954` loaded a schema 6 windowed
fixture derived from the pinned native registration and verifying key.
Its registration digest was
`1df07a77e74aeb99716177cb0689a2dead4f95e9adceefe82a8a533b6194dc3e`.
The public and assigned relations matched at statement digest
`0e2292bbe9c722d7a356a77b431899cc7824300241be655ea2370f9987490fad`.
The same 356-byte SP1 proof satisfied its 5,179 rows, and the
three changed table coordinates were rejected. The fixture streamed
4,500,065,099 bytes in 386.230 seconds with SHA-256
`417a6d4b84b6a151f9a65e1d15719959ece0741436570ba5a58b81ffe8ae86d9`.
The job uploaded zero artifacts. This measurement uses the public
payload fixture and the archived Proof B instance.
[Windowed registration and complete stream](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46724773161/job/142919599613)

Run `46727658331`, attempt 1, at
`1ec11804bde1abf5d78998ecde6b34d7b8029879` sealed a 4,500,065,099-byte
frame under the same registered statement and then downloaded the
pinned SP1 proof. Sealing took 391.675 seconds. The registered
windowed opener verified the proof, checked the same ciphertext at
SHA-256
`68d6e322b0eeae0cbcb4689a034e61cabd81c416e4ea41cf6769307055b6feec`,
and recovered the exact 35-byte public fixture in 713.579 seconds.
The opening Go test command peaked at 8,396,568 KiB RSS. The file
stayed on the hosted runner, and the job uploaded zero artifacts.
[Registered windowed ciphertext round trip](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46727658331/job/142930044516)

The registered layout has 373,382 shared coordinates and 242,954
private coordinates. The private count includes 109,220 folded
remainder bits, 44,076 quotient bits, and 45,351 carry bits. Even
removing all quotient and carry coordinates leaves 526,909 bits,
32,225 above the 4,608-form limit at the maximum payout length.
The `sp1_window_plan_only` test verifies the packed proof and reports
the arithmetic breakdown without generating another ciphertext.

Run `46728587265`, attempt 1, at
`bb9636b07a59c813fa9821ccffb860e237babce9` reverified the same proof
and statement in plan-only mode. The shared coordinates include
204,216 bits for Miller accumulators, 36,576 for Miller square
intermediates, 81,280 for G2 lines, 38,608 for G2 points and 12,702
for other shared inputs. The two accumulator categories account for
240,792 bits. Halving those representatives before accounting for
their additional checking constraints would leave 495,940 bits,
1,256 above the maximum-payout target. The run produced no ciphertext
and uploaded zero artifacts.
[Verified coordinate breakdown](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46728587265/job/142933367430)

The reference implementation of *Pairing Proofs and Polynomial Ring
Relations* batches extension-field products using challenges derived
from commitments to the remainders and aggregated quotients. Its
Gnark circuit relies on backend commitments. The linked Boolean
compiler requires every verification obligation to be in the rows
and refuses stages with deferred commitments. Applying this method
would require representing the transcript and all challenge bindings
in the release relation, then measuring the full Boolean witness.
[Batched pairing protocol](https://github.com/shramee/sotap/blob/8b1f8ae1e5ba2085185fb7e30dab615024b1d8ce/ches27-final/sections/5-proof-batched.tex#L166-L195) ·
[Gnark commitment implementation](https://github.com/mistcash/tiny-gnark/blob/364fd5180c2b800cade9cd8b4821d09dce3c30d9/std/math/emulated/field_polyring.go#L375-L415)

The five-bit by one-bit digit experiment ended when GitHub reported
lost communication with its runner in run `46715530517`, attempt 1.
The job had fetched the pinned outer proof. It left no layout
measurement, step conclusion or downloadable log. The cause of the
runner loss remains undetermined. The follow-up layout uses six-bit
left digits and two-bit right digits. For a 254-bit field word this
changes the number of left by right digit pairs from `51 * 254` to
`43 * 127` before term grouping. The plan-only test measures the
circuit and checks the archived proof first.
[Five-by-one digit attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46715530517/job/142886447668)

Run `46729362933`, attempt 1, at
`ee2de182b55fce341b5f77a76fa0b6f5ecef4713` verified the same outer
proof and rejected the changed table coordinates with six-by-two
digits. It used 612,288 witness bits, 5,179 rows and the same
8,388,608 row points. The 4,048-bit reduction consists of 1,746
quotient bits and 2,302 carry bits. The projected 35-byte frame is
4,470,907,723 bytes. The plan-only command peaked at 10,078,144
KiB RSS and uploaded zero artifacts.
[Six-by-two layout and proof verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46729362933/job/142936159614)

Run `46731074983`, attempt 1, at
`76169dd31195a392753c4471cbb7a8126de1d341` verified the same proof,
rejected changes to the table coordinates, and emitted all
4,470,907,723 bytes in 405.793 seconds. The SHA-256 digest was
`0a3ad659f0c59621bb30fd9ae6afe2c7f704efafd6205b40ff2397ba3955ba75`.
The command peaked at 10,139,392 KiB RSS. It used a counter and
digest sink and uploaded zero artifacts. This verifies the
projected size for the archived proof and 35-byte payload. The
registered round trip above uses the earlier windowed layout.
[Six-by-two complete ciphertext measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46731074983/job/142942273605)

The adaptive digit experiment uses four-bit left digits and two-bit
right digits for folded Miller equations with at most 15 distinct
variable left operands. There are at most 64 digits per operand,
giving at most 960 variable products in each equality of the
reduction. Products with a literal operand contribute linear terms.
Equations above that threshold keep six-by-two digits. The same
folded congruences determine the quotient and carry bounds for
whichever digit widths the equation uses.

Run `46737956507` stopped at the registered Proof B check because
the default acceptance archive did not have a Proof B registration.
The follow-up selects run `46318402491` for the accepted release
and run `46680919057` for its corresponding SP1 proof.
[Initial source selection](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46737956507/job/142966909763)

Run `46738308120`, attempt 1, at
`39fa656dc9228eccefe0a86106543de9109c2b37` verified the same
archived proof, matched the public and assigned statement digest
`ce775d7d6c1543b0c4d1aaedf44c7a48c7bdf967a114804b120b600e5edb4b7c`,
and rejected changes to the table coordinates. The arithmetic
controls also passed for both signs and the changed remainders.
The circuit used 611,194 witness coordinates, 5,179 rows and
8,388,608 row points. Relative to six-by-two digits it saves 472
quotient and 622 carry coordinates. The 35-byte ciphertext size
projects to 4,463,027,723 bytes. The command took 332.34 seconds,
peaked at 10,083,888 KiB RSS and uploaded zero artifacts. This
run measured the plan. An additional 116,510 witness coordinates
would need to come out to reach the 4,608-form byte boundary with
the maximum payout in the existing point encoding.
[Adaptive layout and archived proof verification](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46738308120/job/142968189762)

Run `46739811104`, attempt 1, at the same revision verified the
archived outer proof with SHA-256
`50dd1922defb91978e9e5d199f436cf6ebcf37343bdf183260eab8bc0eb0826c`
and rejected altered table coordinates. The 35-byte payload emitted
all 4,463,027,723 projected bytes in 567.072 seconds with SHA-256
`c96e31f8beb19286f6e243abe9b3902be225a98955a3acfd4ab113e72a285c88`.
The command took 948.34 seconds and peaked at 10,130,700 KiB RSS.
It used a counter and digest sink and uploaded zero artifacts.
[Adaptive complete ciphertext measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46739811104/job/142973540754)

At 611,194 coordinates the 10 GiB cap permits 3,072 forms and
47 Module-SIS rows with a 128-by-12 grid. The 16,384-byte payload
projects to 10,735,282,664 bytes, leaving 2,135,576 bytes of
headroom. The same grid fits through 611,316 coordinates and
exceeds the cap at 611,317. The six-by-two layout with 612,288
coordinates permits 2,496 forms and 38 rows at this payload size.
The next larger grid has 3,328 forms and needs a verifier with
at most 585,460 coordinates under the same cap. These boundaries
use the current group encodings and unchanged row domain.
[Five- and ten-GiB parameter checker](../research/authorization-proof/praxis_parameter_check.py)

Changing the quotient and remainder splits trades G1 powers for G2
chunk elements. With this domain and payout, minimizing those bytes
over admissible chunk counts gives 22 quotient and 16 remainder
chunks for 3,072 forms. The adaptive layout then projects to
10,716,637,864 bytes, saving 18,644,800 bytes versus the 11/8 split.
The 47-row grid fits at 612,385 coordinates and exceeds the cap at
612,386. This also puts the measured six-by-two width of 612,288
within the 47-row byte budget for the 22/16 split.

For 3,328 forms the best split is 21/16 at the width ceiling of
586,432. For 4,608 forms the best split is 18/16 at 495,313.
Adding a coordinate at either ceiling exceeds the cap. There is no
even divisor of the BN254 scalar modulus minus one between 3,072
and 3,328. At 611,194 coordinates, a grid with at least 3,328 forms
would already need at least 11,074,242,205 bytes for the coordinate
records alone. This lower bound follows from `K1 * K2 = n / 2` and
the per-coordinate cost `32 + 64*K1 + 768*K2`. These are size
calculations. The 47-row stream test uses the 11/8 split.
[Configurable BN254 envelope](../research/authorization-proof/praxis_parameter_check.py)

Run `46744213747`, attempt 1, at
`8806f22eace83057c58d8347db673afb07e6625f` wrote and opened a
294,589-byte BN254 fixture with 22 quotient and 16 remainder
chunks. It checked the exact-size budget, the layout binding and
the refusal of altered or truncated ciphertext. The default
12,637-byte fixture also passed. This test uses one witness bit
and a synthetic payload.
[Alternate chunk count round trip](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46744213747/job/142989308075)

Run `46740949791`, attempt 1, at
`071483baaa232c6ad2cca271ff113b4af4d7c080` checked the 47-row
profile at two search ranges. The flat MATZOV/GSA reference at
12,288 and 16,384 sampled columns returned log2 costs of 72.397
and 72.133 at `2^54`, and 80.320 and 80.432 at `2^64-2`.
The latter raises the reference cost from 66.825 in the earlier
38-row test at the same range. All four estimates fall below
the counted `2^107.219169` monitor cost. The `2^54` candidate
requires a giant-step budget input of 89,606,373,833 for the
`2^-100` exhaustion bound with a `2^28` baby-step table.
The estimate job uploaded zero artifacts.
[47-row reference estimates](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46740949791/job/142977663563)

Run `46740956440`, attempt 1, at the same revision verified the
same archived SP1 proof and rejected altered table coordinates.
It streamed 10,735,282,664 bytes for the `2^54` profile with a
16,384-byte synthetic payload in 901.395 seconds. This matches
the projection and leaves 2,135,576 bytes below the 10 GiB cap.
The stream SHA-256 was
`30d32b1bd95c3a38692edb60a2ddbafd5f86f809dcdc2b6a89877ec4439897e6`.
The command took 1,169.29 seconds and peaked at 10,125,748 KiB RSS.
It wrote to a counter and digest sink and uploaded zero artifacts.
The run measured encryption using a retained proof and synthetic
payload.
[47-row ciphertext measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46740956440/job/142977684398)

Run `46721351002`, attempt 1, at
`ce6c6adccde7f6ff1f9d370fcc5e3b21b4b9ed01` verified the same retained
outer proof with a terminal correction fixed to one. The circuit
removed the correction coordinates and rejected an altered terminal
accumulator. The complete layout used 632,872 coordinates and 5,239
rows. The 35-byte fixture streamed 4,619,172,395 bytes in 396.925
seconds, with SHA-256
`ee666df0dd5cf121bbbabd71f25e369c8448e59f81956a2b62967720c49cf9a1`.
This run uploaded zero artifacts. Compared with the earlier windowed
measurement, this frame is 119,107,296 bytes larger. Its layout remains
experimental.
The folded reduction hints account for 44,052 quotient coordinates and
45,339 carry coordinates. Removing both categories would still leave
543,481 coordinates in this layout. Meeting the denser grid target also
requires changes to the retained field representatives or the shared trace.
[Unit-correction proof and ciphertext measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46721351002/job/142907342509)

The regular release path at the linked-window integration revision
`90bce04211b1aaf92c52174634be2fe716fe389c` and the shared digit cache
revision `ef19563219d1e12a4da84a78f2f5985b0c64b6ee` reproduced the established
statement digest `d77d030add2fe23bf90b3df1027f82fcacb0aa45762280aa9e14371ab08bf76b`
and verified the 81,810-byte packed witness for the retained proof. The
registered payout mismatch control produced no ciphertext.
[Regular release path regression](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46708201102/job/142860124814) ·
[Shared digit cache regression](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46715581443/job/142886620279)

The 616,336-coordinate layout still exceeds the numerical extraction
bound at the retained search range. At search ranges `2^52` and
`2^64-2`, the numerical checks pass for the largest grid in the
10 GiB envelope. That grid has 2,496 forms and 38 Module-SIS rows,
with a projected frame of 9,875,204,427 bytes. Run `46713120105`,
attempt 1, at `322a53e8037121b7ee579072d439ebb7bdf4f15d` returned
MATZOV/GSA flat SIS log2 costs of 58.412 and 66.825, respectively.
Each estimate agreed at the 8,192, 12,288 and 16,384 column caps.
Both estimates fall below the research screen. This reference leaves
structured Module-SIS hardness and the 100-bit qualification open.
[Windowed layout SIS reference](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46713120105/job/142877775890)

Run `46716195499`, attempt 1, at
`591d0fd7eed57e82f135700c5a6481ba73389174` evaluated a target of 494,000
coordinates at the same row domain. The largest grid has 71 Module-SIS
rows and projects 10,722,649,355 bytes for the 35-byte fixture. At `2^53`,
the flat SIS log2 reference costs are 106.877 and 106.836. At `2^54`,
they are 108.018 and 107.995. These estimates use the 12,288 and 16,384
column caps, respectively. The second range clears the counted monitor
terms of about `2^107.768` operations, before fixed setup and lifting.
The verifier still needs to reach the target width, and the full
reduction budget and structured Module-SIS hardness remain open.
[494,000-coordinate SIS reference](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46716195499/job/142888823225)

At the same row domain, the 4,608-form grid fits up to 494,685
coordinates for the 35-byte fixture. It fits up to 494,684 for the
16,384-byte payout limit. The projected frames at those boundaries are
10,737,403,531 and 10,737,398,344 bytes, respectively. Adding one
coordinate in either case reduces the largest grid within the cap to
4,096 forms. The parameter checker accepts an exact payout length with
`--bn254-payload-bytes`. These are size limits for the grid at this
domain. The SIS estimate above uses the 494,000-coordinate profile.
[BN254 frame calculation](../research/authorization-proof/praxis_parameter_check.py)

The parameter checker also bounds the chance that the honest centered
sample lies outside the implemented signed search intervals. It uses
the independent uniform samples from Lemma 5.5 and retains a two-unit
margin for rounding. For the 494,000-coordinate target at `2^54`, the
current budget and a `2^28`-entry baby-step table give a conservative
upper bound of `2^-17` for interval exhaustion. The same analysis
gives a sufficient giant-step budget input of 80,558,834,299 for a
`2^-100` exhaustion bound with that table. This calculation concerns
honest sampling and coverage. Opening time and cryptographic security
require their own evidence.
[Centered sampler and search analysis, Praxis v1](https://arxiv.org/pdf/2611.28552v1#page=48) ·
[Search window calculation](../research/authorization-proof/praxis_parameter_check.py)

Run `46717464512`, attempt 1, at
`80e29e01a30925d8c94249c299c73571797cca83` measured the signed search on
hosted Linux x86-64. It recovered the deterministic positive offset
`1827529431941962806`, one standard-deviation-scale offset used by the
test, with a `2^28`-entry baby-step table and a giant-step budget input
of 80,558,834,299. The search took 1,114.329 seconds. The Go test command
took 1,145.47 seconds and peaked at 2,814,344 KiB RSS. The test used a
target group element derived from the known exponent and uploaded zero
artifacts. The timing covers that offset and includes construction of
the table. Complete opening and the time to exhaust the configured
interval require separate measurements.
[Frontier search timing](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46717464512/job/142893404642)

Run `46723088118`, attempt 1, at
`57ca1e8906abb3646bdfdb17ad036b6d7a5f222f` recovered the same offset
with the same table size, search range and interval budget after
deferring signed exponent construction to candidate table matches.
The search took 947.569 seconds and the Go test command peaked at
2,819,204 KiB RSS. The signed interval boundaries, recurrence comparison
and authenticated ciphertext fixture passed in the same job. The two
hosted measurements observed a 166.760-second difference. Runner
placement and the random projection can also affect elapsed time.
[Deferred anchor search and controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46723088118/job/142913545386)

For the same target, the explicit fixed terms of Proposition B.15
contribute 149,439,957,786,789 operations in its model, excluding the
code description and lifting. This leaves the counted log2 budget at
107.768184 to six decimal places. Lemma B.9 allows up to 31,615,936
integer programs of dimension at most four across the two lifting
calls in a reduction. Their concrete cost and the Hermite normal form
cost remain open.
[Lifting and reduction cost, Praxis v1](https://arxiv.org/pdf/2611.28552v1#page=58)

Appendix B.5 includes each oracle call in the adversary's running
time. With a `2^100` total time cap, the group calls and the two hash
query counts therefore share the same budget. The charges in the
proof of Proposition B.15 are 148, 66 and 3, respectively. With the
strict cap of `2^100-1` group queries, the maximum charged total
including the adversary is `149 * 2^100 - 82`. The counted cost
including the fixed terms is approximately `2^107.219169`.

At the `2^54` search range, using 107.9945 as the lower edge of the
rounded 107.995 SIS reference leaves roughly `2^106.728273`
operations for the remaining code and lifting terms in that comparison.
Lemma B.9 bounds each integer program by 988,001 inequalities for
this layout. Its stated generator-entry and solution-coefficient
bounds give 554 and 1,850 bits. A concrete lifting-cost bound and a
structured Module-SIS analysis remain open. Section 6.2 of Praxis also
reports a separate concrete estimate of about `2^103` operations for
discrete logarithms in the BN254 target group.
[Oracle accounting](https://arxiv.org/pdf/2611.28552v1#page=58) ·
[Lifting dimensions and coefficients](https://arxiv.org/pdf/2611.28552v1#page=54) ·
[Concrete target-group estimate](https://arxiv.org/pdf/2611.28552v1#page=36)

Run `46730263743`, attempt 1, at
`76169dd31195a392753c4471cbb7a8126de1d341` compared three search ranges
at 494,000 coordinates and 71 Module-SIS rows. The intermediate range
`3 * 2^52` produced MATZOV/GSA flat SIS reference costs of
`2^107.447` and `2^107.424` at the 12,288- and 16,384-column caps.
The smaller estimate leaves approximately `2^104.507367`
operations above the counted reduction terms in that comparison.
The two `2^53` estimates fall below those terms. The frame stays at
10,722,649,355 bytes for the 35-byte fixture.

For the intermediate range, the same honest exhaustion bound of
`2^-100` at table size `2^28` needs a giant-step budget input of
60,419,125,725. The `2^54` range needs 80,558,834,299.
The opening benchmark uses the same deterministic offset formula
for both ranges. Its search starts from a known group element.
[Three-range SIS reference and counted cost comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46730263743/job/142939378610)

Run `46731312142`, attempt 1, at
`d5d4247f102b2c0239750b52084e56fdfe743d43` recovered the deterministic
offset `1370647073956472104` at the intermediate search range in
720.616 seconds. The Go test command took 740.47 seconds and peaked
at 2,820,868 KiB RSS. The command also passed the signed interval
boundaries, recurrence comparison and authenticated ciphertext
fixture. It uploaded zero artifacts. The timing covers one known
group target at the intermediate range.
[Intermediate signed search](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46731312142/job/142943121484)

#### Five- and ten-GiB reference grids

The parameter checker can apply an explicit byte cap to the full
frame. These examples include the maximum 16,384-byte payout and
use a 1,024-point coset with 8,388,608 row points.

| Witness coordinates | Cap | Forms | Module-SIS rows | Minimum frame for that form count |
| ---: | ---: | ---: | ---: | ---: |
| 612,288 | 5 GiB | 576 | 8 | 4,784,756,008 bytes |
| 612,288 | 10 GiB | 2,496 | 38 | 9,810,829,608 bytes |
| 495,940 | 10 GiB | 4,096 | 63 | 10,253,889,416 bytes |
| 494,684 | 10 GiB | 4,608 | 71 | 10,737,398,344 bytes |

The 612,288-coordinate figures use the measured six-by-two verifier
width. The table selects the largest form count that fits each cap.
The 495,940- and 494,684-coordinate entries are design points.
For each row, the calculator still selects the stated form count
at its minimum frame size and drops to a smaller grid one byte below.
[Parameter checker](../research/authorization-proof/praxis_parameter_check.py)

Forcing 4,608 forms at 612,288 coordinates would require at least
13,270,460,200 bytes in the current encoding. A prospective bit
stream with 255-bit G1 and 509-bit G2 records would save one and
three bits per point, respectively. Those records can use one sign
bit and a reserved out-of-field X coordinate for infinity. With no
padding between point records, the model raises the 4,608-form
width ceiling to 497,198 at the same cap and payout. At 612,288
coordinates it still needs at least 13,203,881,307 bytes. These
figures price the proposed packing with the same header and group
points. They leave a gap of 115,090 witness coordinates at 10 GiB.
[Existing point counts and framing](../research/authorization-proof/internal/praxis/layout.go)

Run `46735200120` stopped before making an estimate because the
unprivileged container could read a named profile without listing
the mounted directory. The next revision provided the profile names
explicitly. Run `46735672189` then loaded the eight-row grid and
stopped in the pinned estimator's automatic block search. That
failure yielded no finite cost. The revised benchmark queries the
same MATZOV/GSA cost model with block size 40 and dimensions 1,536
and 2,048 for the eight-row case.
[Directory enumeration failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46735200120/job/142957080785) ·
[Automatic block search failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46735672189/job/142958748599)

Run `46736126693`, attempt 1, at
`005c79619884e552c3ce19b29c7ae4e358dd8254` completed all five
profiles and uploaded zero artifacts. The eight-row values are
fixed-block estimates for dimensions 1,536 and 2,048. The other
rows use the automatic estimator at 12,288 and 16,384 sample
columns. All figures use the pinned MATZOV/GSA flat SIS reference.

| Witness coordinates | Cap | Search range | Reference log2 operations |
| ---: | ---: | ---: | ---: |
| 612,288 | 5 GiB | `2^64-2` | 44.592, 45.101 |
| 612,288 | 10 GiB | `2^64-2` | 66.825, 66.825 |
| 495,940 | 10 GiB | `2^60` | 103.304, 102.520 |
| 495,940 | 10 GiB | `2^64-2` | 107.733, 107.359 |
| 494,684 | 10 GiB | `2^54` | 108.018, 107.995 |

At 495,940 coordinates the `2^64-2` range clears the counted
`2^107.219169` monitor terms in both samples. Its sufficient
giant-step budget input for the honest `2^-100` exhaustion bound
is 82,654,064,998,262 with the same `2^28`-entry table. The
494,684-coordinate point at `2^54` needs 80,614,586,057. This is
about a 1,025-fold budget difference. The figures are analytic
budgets for the configured interval coverage. The run measured
flat SIS estimates and computed ciphertext sizes. Complete opening
time and structured Module-SIS security require separate evidence.
[Five-profile reference results](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46736126693/job/142960378957)

Run `46752978586`, attempt 1, at
`27b38af3ffa304428b5f4cec5c030fc0ebd72e1e` used the same
estimator for three intermediate limits. Each row uses `2^64-2`,
the 11/8 chunk split and a projected frame for a 16,384-byte payout.

| Witness coordinates | Forms | Module-SIS rows | Projected bytes | Flat reference log2 operations |
| ---: | ---: | ---: | ---: | ---: |
| 585,460 | 3,328 | 51 | 10,737,401,160 | 86.923, 88.425 |
| 539,817 | 3,712 | 57 | 10,737,402,056 | 98.507, 96.998 |
| 519,509 | 4,096 | 63 | 10,737,405,288 | 107.733, 107.359 |

At each width ceiling, adding a coordinate drops the largest grid to
the preceding form count. The 63-row comparison clears the counted
`2^107.219169` monitor terms in both samples. The narrower margin
allows about `2^103.926570` operations for terms outside that count.
This design point requires 91,685 fewer coordinates than the measured
611,194-coordinate verifier and a sufficient giant-step budget input
of 84,595,275,078,874 for the `2^-100` honest exhaustion bound. These
estimates leave the concrete opening time, full reduction cost and
structured Module-SIS hardness open. The job uploaded zero artifacts.
[Intermediate 10 GiB reference profiles](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46752978586/job/143020828755)

Run `46753970522`, attempt 1, at
`fd1d095e7097fb940cd073e63c458f36a802a421` kept the 63-row frame at
10,737,405,288 bytes and varied the search range. The two estimates
use 12,288 and 16,384 sample columns.

| Search range | Flat reference log2 operations | Sufficient giant-step budget input |
| ---: | ---: | ---: |
| `3 * 2^62` | 107.162, 106.789 | 63,446,456,309,156 |
| `7 * 2^61` | 107.447, 107.076 | 74,020,865,694,015 |
| `15 * 2^60` | 107.625, 107.086 | 79,308,070,386,444 |
| `31 * 2^59` | 107.628, 107.356 | 81,951,672,732,659 |
| `63 * 2^58` | 107.629, 107.358 | 83,273,473,905,767 |

The smallest tested range where both references exceed the counted
`2^107.219169` terms is `31 * 2^59`. It reduces the sufficient interval
budget by 3.125 percent from `2^64-2`, and the smaller reference leaves
about `2^103.885903` operations for the remaining terms. The interval
budget is an analytic bound. Full opening and structured security
remain unverified for this design point.
[63-row opening range comparison](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46753970522/job/143024383125)

#### Form ring degree

The ring in Praxis Section 3.4 is `Z[Y]/(Y^d+1)`. At degree one
it is isomorphic to `Z`, so the matrix instance is ordinary SIS.
At a verifier width of 519,509, degrees one and eight both permit
4,176 forms with a 174-by-12 grid and an 11/8 chunk split. The
projected 16 KiB frame is 10,671,331,432 bytes. The degree-one matrix
requires 2,168,954,250 field samples per full expansion. Degree eight
requires 270,669,920 samples and retains the module structure.

Run `46756178881`, attempt 1, at
`8b59e8799c73deabc51915068ccc7445a59eeef5` used the pinned
MATZOV/GSA estimator. At `2^62`, the two degree-one estimates were
108.875 and 108.806, and the degree-eight references were 108.589
and 108.525. At `2^60`, both estimates for each degree were below
the counted 107.219169 log2 reduction cost. The degree-one layout
at the measured width of 611,194 coordinates reached only 82.043
and 82.284 at `2^64-2`. The `2^62` options at 519,509 coordinates
each require an analytic giant-step budget input of 21,148,818,769,720
for the `2^-100` honest exhaustion bound.
[Praxis Section 3.4](https://arxiv.org/pdf/2611.28552v1#page=23) ·
[Ring degree estimates](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46756178881/job/143032236187)

#### Point encoding and the degree-one form budget

The 611,194-coordinate registered layout permits 3,072 forms in the
10 GiB envelope with 11/8 chunks and a 16 KiB payout. Packing the
existing affine coordinates and tags at 255 bits in G1 and 509 bits
in G2 saves 52,968,020 bytes in the model and still permits 3,072
forms. Praxis Section 6.3 uses 766 bits per batch of one G1 and one
G2 point or three G1 points. This is close to the sum of their
compressed widths.

Run `46804140906`, attempt 1, at
`80b81488682e3a4ec8550275b710af6f41fd664f` varies the fixed-width
G2 encoding while keeping the same verifier, 255-bit G1 records,
11/8 chunks, a degree-one ring and search range `2^64-2`.
The SIS estimator is pinned at `67e4e7d7f658b572128c22698a0fb6226e1e8358`.

| G2 bits per point | Forms | Projected frame bytes | SIS log2 operations at 12,288 and 16,384 columns |
| ---: | ---: | ---: | ---: |
| 384 | 4,096 | 10,715,415,067 | 109.161, 109.088 |
| 371 | 4,176 | 10,737,173,995 | 111.307, 110.985 |
| 342 | 4,608 | 10,722,780,859 | 123.749, 123.741 |
| 256 | 6,144 | 10,715,415,323 | 210.069, 168.952 |

The 4,096-form grid allows at most 385 bits per G2 point with this
chunk split. Both 384-bit estimates exceed the counted 107.219169
log2 reduction cost before code and lifting. The two sample caps at
256 bits exhibit substantially different estimates. These profiles
assume hypothetical encodings. The run generated no ciphertext or
artifacts. An efficient lossless codec at these widths, a complete
reduction bound and a full opening at this search range remain
unverified. The analytic giant-step budget for the honest
`2^-100` tail is 91,756,926,802,953 with a `2^28` baby-step table.
[Pinned SIS sweep](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46804140906/job/143197781784) ·
[Praxis v1, Section 6.3](https://arxiv.org/pdf/2611.28552v1#page=36)

#### Degree-one round trip and form generation

Run `46756542035`, attempt 1, at
`30d71d3962be0943f557a39919e3af6e9d115e84` exercised the existing
BN254 encoder and opener with a degree-one, three-row form matrix.
The one-witness-bit fixture wrote and authenticated a 12,637-byte
frame and rejected changed or truncated data. Its subtest took 0.19
seconds.
[Degree-one BN254 round trip](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46756542035/job/143033527578)

Run `46802069326`, attempt 1, at
`4b967e12c3fe1d816c86b8128928b2b893060849` measured form generation
at 519,509 coordinates and 4,176 forms. Both measurements used
the same synthetic Boolean vector with 259,930 set bits. The
degree-one path sums selected scalar columns directly.

| Ring degree | Rows | Sampled field elements | Form-generation time |
| ---: | ---: | ---: | ---: |
| 1 | 4,175 | 1,085,211,925 | 243.826 seconds |
| 8 | 521 | 269,561,232 | 26.959 seconds |

The form digests are
`0a7b296c0cfc2640c988a58c67a9a01d318786eb7e2c82e36331b6f9c873eb06`
and `7fcc05cec6f411b64c026ad7b576e71a5072395d3517f1dd24beccf227eec460`,
respectively. The combined test command peaked at 623,368 KiB RSS
and uploaded zero artifacts. The multi-byte scalar column sum
and the one-bit ciphertext fixture both passed. The large fixture
measures the form stage with a synthetic input. Qualification still
requires a full verifier at this width and its authenticated
ciphertext opening.
[Hosted form expansion and degree-one controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46802069326/job/143190742825)

#### Squaring in the BN254 Miller quotient

The adaptive layout measured 204,216 shared coordinates for Miller
accumulators and 36,576 for intermediate squares. Those counts cover
79 twelve-coefficient representatives. An element `a+b*w` modulo
`Fp6*` can use the ratio `a/b` with a separate flag for the identity
class. The experiment checks the square in that representation using
six base-field equalities. It handles the identity and the class of
`w`, whose square lies in `Fp6*`.
[Adaptive coordinate measurement](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46738308120/job/142968189762) ·
[Algebraic torus representation](https://eprint.iacr.org/2003/039)

Run `46794130460`, attempt 1, at
`aeeeddb5c86974c838937d994b2181e3c6a92715` packed and checked the
Boolean rows for one square. The quotient circuit used 3,316 witness
bits, with 3,050 shared, and 356 rows. The full extension-field square
used 6,950 witness bits, with 6,096 shared, and 48 rows. The quotient
circuit agreed with the native square for ordinary, rescaled, order-two,
and identity inputs and rejected a changed output coordinate or flag.
The same job reverified the archived SP1 proof in the existing
611,194-coordinate adaptive layout and uploaded zero artifacts.
[Packed square and adaptive layout controls](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46794130460/job/143163855784)

Run `46795290144`, attempt 1, at
`ae47f0d916e718008da5e4bcacdff70934a5b9f5` aggregated the identity
checks into sums of at most 113 range-checked limbs. Each sum is
strictly below the scalar modulus. The quotient square kept its
3,316 witness bits and used 20 rows. The tests checked the same
four native inputs, the invariance of the encoding under a nonzero
subfield scale, and refusal of changes to the flag, low limb and
high limb. The adaptive proof replay passed. The job
uploaded zero artifacts.
[Packed square with aggregated identity checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46795290144/job/143167793083)

Run `46798491487`, attempt 1, at
`31c6c77f19771c2c8d257f030e924325f03d19f5` added a complete zero-digit
transition with one variable and one fixed Miller line. For a squared
class `[x:b]`, output class `[y:d]` and line product `E+Ow`, the
quotient circuit checks the determinant
`E*(yb-dx)+O*(yx-vbd)=0`. The tests covered finite and identity
inputs and outputs, confirmed agreement with native field arithmetic
and refused a zero line factor or changed trace fields.

| Packed zero-digit transition | Witness bits | Shared bits | Rows |
| --- | ---: | ---: | ---: |
| Current full field | 11,790 | 9,144 | 57 |
| Quotient with both identity charts | 13,757 | 7,623 | 93 |

The first quotient construction saves 1,521 shared bits in this
fixture and adds 1,967 total bits. The discarded square coefficients
are outweighed by the two reduced determinant factors and the
retained square class. The job also replayed the registered
adaptive-47 proof and uploaded zero artifacts.
[Mixed Miller transition and adaptive proof checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46798491487/job/143178529658)

#### Finite affine charts from the residue kernel

The residue equation has an order-`r` kernel in
`Fp12*/Fp6*`. Multiplying the inverse root by a kernel generator
preserves the terminal pairing relation. For the signed window,
each candidate trace state is a fixed class times a signed power
of that root. The test checks that the exponent for every state
is nonzero modulo `r`. Each such state can therefore exclude at
most one choice of kernel shift from the finite affine chart.
With 149 states, 150 distinct shifts suffice. The terminal
equation compares two classes directly.

Run `46799692562`, attempt 1, at
`0245645541c3d0257dad30ecbe87333eed1d125e` checked the 149 kernel
actions on the retained verified SP1 proof, including the
precomputation, signed rounds and Frobenius terms. The first
nonzero shift kept all 149 states in finite charts, and the
pairing correction remained in `Fp6*`. The same job reverified
the adaptive-47 Boolean witness and uploaded zero artifacts.
This result establishes a finite chart assignment for the
trace. The full quotient verifier still needs a circuit-level
measurement of its mixed and terminal arithmetic.
[Residue-chart and adaptive proof checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46799692562/job/143182652390)

Run `46801137480`, attempt 1, at
`126f2408d5f63f85625c48b7bd929027ff7eae09` packed the finite-chart
zero-digit transition. It checks `2xz=x²+v` for the squared ratio
`z` and distributes the linear difference `y-z` through the
line product. It retains one reduced product, `yz-v`, in the
determinant check. The packed stage used 11,984 witness bits,
7,620 shared bits and 69 rows. It matched native arithmetic for
finite and subfield-rescaled inputs and rejected changes to the
square, line or output. The test also exercised the cases where
an identity class requires selection of a different root.

The finite-chart stage uses 194 more bits and 12 more rows than
the full-field fixture. At these fixture widths, counting the
previous accumulator once across linked rounds changes the
estimated cost of each interior replacement to an increase of
1,718 bits. The adaptive-47 replay again verified its 611,194
coordinates. The job uploaded zero artifacts.
[Finite-chart Miller transition and adaptive proof checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46801137480/job/143187577243)

Replacing only the 79 shared representatives with six coefficients
and one flag per representative would remove 120,317 coordinates.
This leaves 28,632 additional coordinates at the 519,509 target
relative to the current count, before any change in private
allocations. The complete mixed square and line products, table
products and terminal relation still need a compiled quotient
relation that fits that budget.

With degree one, 519,509 witness coordinates, a 16 KiB payout, the
`2^62` search range and 11/8 chunks, the envelope permits 4,176
forms at both 8,388,608 and 16,777,216 row points. The projected
frames are 10,671,331,432 and 10,729,256,328 bytes. At
33,554,432 row points the same calculation selects 3,744 forms
and a 10,244,335,816-byte frame. These are parameter calculations
for an unbuilt verifier. The larger row domains still need opening
and SIS measurements.
[BN254 envelope calculator](../research/authorization-proof/praxis_parameter_check.py)

#### Cyclotomic quotient of the Miller trace

The map `P(m) = m^((p^6-1)(p^2+1))` maps nonzero Miller values to
the subgroup of order `Phi12(p) = p^4-p^2+1`. Its kernel is exactly
`Fp6* Fp4*`. For the BN254 prime subgroup order `r`, the projection
exponent is coprime to `r` and the residue exponent
`lambda = 6u+2+p^3-p^2+p` has gcd `r` with `Phi12(p)`. Thus the
projected residue equality `P(m) P(root)^lambda = 1` holds for some
nonzero root exactly when the final exponent of `m` is one. Each
nonzero trace exponent still excludes at most one shift.

Let `v=w^2`, `a=w^3` and `xi=w^6` in the existing BN254 tower.
For a nonidentity projection `z`, the Cayley ratio
`t=a(z+1)/(z-1)` lies in `Fp6`. Writing
`t=t0+t1*v+t2*v^2`, the norm of `z` to `Fp4` gives
`3*t0^2+xi=3*xi*t1*t2`. Since `-3` is square and `xi` is nonsquare
in `Fp2`, both `t1` and `t2` are nonzero. The pair `(t0,t1)`
therefore determines the projection.

Run `46804891411`, attempt 1, selected the default release archive,
which lacks the registration required by this replay, and stopped
before circuit tests. Run `46805166190`, attempt 1, ran revision
`144e32d4d03890acc66e5b8536c624b1b9ceffca` with the matching
release and Groth16 archive pins. It reconstructed the
two-coordinate projection at all 149 states of the verified SP1
trace on the first nonzero shift. Every projection was invariant
under the tested nonzero `Fp4` scaling, and the terminal pairing
equality held. The same job checked the registered 611,194-bit
adaptive layout across 5,179 rows. It produced zero artifacts.
[Archive selection failure](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46804891411/job/143200306944) ·
[Pinned cyclotomic trace and adaptive proof replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46805166190/job/143201239420)

There is also a linear representative of the same quotient. First
divide by a nonzero `Fp6` scalar so that the representative is
`t+a`, with `t` outside `Fp2` for a nonidentity class. Multiplying
by `1+h*a` changes the ratio to `(t+xi*h)/(1+h*t)`. For
`k=t1^2-t0*t2` nonzero, choose `h=t2/k`. The highest coefficient
of `(1+h*t)^-1` has numerator `h*(h*k-t2)`, so the new ratio
has degree at most one in `v`. If `k=0`, multiply by `a`; the
new ratio `xi/t` has the same property. For a degree-one ratio with
nonzero linear coefficient, the only scale that keeps this form is
the trivial one modulo `Fp2*`. Each nonidentity class has a unique
representative `b0+b1*v+a` with `b1` nonzero. Independent field
arithmetic checked both normalization branches and invariance under
nonzero factors from both subfields.

For the native sparse line `1+c*w+d*w^3` with `c` nonzero,
multiplication by `1-d*a` gives its representative coefficients
`b0=-xi*d` and `c*b1=1-xi*d^2`. The case `c=0` lies in
`Fp4*` and represents the identity. Inversion negates both
coordinates. Frobenius maps stay within the linear slice because
the images of `v` and `a` are fixed `Fp2` multiples of those
basis elements. Field tests checked eight nonidentity lines,
the identity line branch, inversion and the first three Frobenius
maps. The mixed multiplication still needs its quadratic encoding.

Replacing the 79 shared twelve-coefficient trace values with four
base-field coefficients each saves 160,528 coordinates before
constraining the transitions. At the 519,509-coordinate design
point that leaves 68,843 coordinates for the net additional
arithmetic.

#### Packed cyclotomic transitions

Run `46806753706`, attempt 1, at
`ae951d98cc65794c4070a14b404028ccb9024b03` checked the finite
gauge of the linear representative. The mixed equation binds a
square followed by one variable and one fixed Miller line. It
matched a native transition with and without subfield scaling and
rejected changes to the square, line, gauge and output. The job also
reverified the registered adaptive layout and the 149 projected
states. It produced zero artifacts.
[Packed transition and adaptive proof replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46806753706/job/143206598505)

Another square normalizes the coefficient of `v` to one and
writes the input and output as `A+v` and `B+v` for `A,B` in
`Fp4`. Let `C` be the conjugate of `B` over `Fp2`. The product
`(A+v)^2(C+v)` has coefficients `D0=A²*C+xi`,
`D1=A²+2A*C` and `D2=2A+C`. The two equations
`D0=r0*D2` and `D1=r1*D2` with `r0,r1` in `Fp2` certify
membership in `Fp6* Fp4*`. This square uses `D2` as the pivot
and needs a different chart when the pivot vanishes.

| Packed fixture | Witness bits | Rows |
| --- | ---: | ---: |
| Full-field square | 6,950 | 48 |
| Cyclotomic square with finite gauge | 5,666 | 32 |
| Cyclotomic square with coefficient pivot | 4,522 | 24 |
| Full-field mixed step | 11,790 | 57 |
| Cyclotomic square and mixed lines | 17,228 | 109 |

Run `46807486500`, attempt 1, at
`be5096f5124f9da8230db1256d3013cb2768bedc` measured the
coefficient-pivot square and rejected a changed ratio. The first
measurement-only dispatch stopped on formatting differences.
The corrected run executed the arithmetic tests and produced
zero artifacts. The full mixed prototype uses 5,438 more bits than
the current stage. The cheaper square saves 1,144 bits relative
to the finite gauge square in isolation. The quotient still
needs a lower-cost mixed multiplication before use in the
registered verifier.
[Initial measurement dispatch](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46807328305/job/143208531023) ·
[Coefficient-pivot and reference measurements](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46807486500/job/143209062467)

#### Miller schedule alternatives

An exact signed-digit search over precomputation chains up to
five operations, with odd magnitudes at most 15, checked each
selected affine addition against the full twist order. The
active 64-doubling scalar can use 11 nonzero rounds by adding
`3Q=Q+2Q` to the `5Q,7Q` table. The candidate needs one extra
precomputed line and one fewer main-loop addition. The best
10-addition schedule in the search uses five precomputation
operations.

Runs `46808621874` and `46808621792`, both attempt 1, compared
the 12- and 11-addition schedules at
`65335105d9114fa49595958d8e79b029542641e1`. Both used the same
retained release registration, 356-byte SP1 proof, adaptive
digits, 47-row grid, 11/8 chunks and 16 KiB payload. Both replayed
the native pairing class, matched their public and assigned
statement digests and checked the complete Boolean witness.
The candidate also rejected mutations to the linked `3Q` point
and its Miller table value.

| Measured schedule | Witness coordinates | Quadratic rows | Projected frame bytes |
| --- | ---: | ---: | ---: |
| Registered 12 additions | 611,194 | 5,179 | 10,735,282,664 |
| Experimental 11 additions | 613,896 | 5,203 | 10,782,413,416 |

The 12-addition statement reproduced digest
`ce775d7d6c1543b0c4d1aaedf44c7a48c7bdf967a114804b120b600e5edb4b7c`.
The 11-addition statement has digest
`14238b07057ca2a215839c71795c53403aae02ec5c15d7b456cee9058a46b64d`.
One fewer main-loop addition saves 540 private Miller coordinates
and 730 private G2 line coordinates. The remaining private
coordinates increase by 2,956, including 2,534 in the `3Q`
Miller product, and shared coordinates increase by 1,016. The
result adds 2,702 coordinates and exceeds 10 GiB by 44,995,176
bytes at the registered grid. The same-domain envelope selects
at most 2,784 forms at degree one or 2,496 at degree 64 for the
candidate, including with 22/16 chunks. Both replays ran in plan
mode with zero uploaded artifacts.
[Registered schedule replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46808621874/job/143212874990) ·
[Eleven-addition schedule replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46808621792/job/143212874511)

Vercauteren's BN seed vectors `[u+1,u,u,-2u]` and
`[2u,u+1,-u,u]` are nondegenerate at this seed. Both residue
exponents have gcd `r` with `Phi12(p)`. Their gcds with
`p^6+1` are `10*r` and `2*r`, respectively. A residue-root
check needs the cyclotomic quotient or a cofactor correction.
A seed schedule with magnitudes in `{1,5,7}` has 62 doubles
and 13 nonzero rounds before its distinct Frobenius tail.
[Optimal Pairings, Theorem 4 and Section IV](https://homes.esat.kuleuven.be/~fvercaut/papers/optimal.pdf#page=4)

#### Grouped bounds for folded Miller arithmetic

Each folded product sum has a signed quotient interval and a
second congruence with a small power-of-two modulus. The second
congruence has its own signed carry interval. The compiler can
group four left digits of a bilinear term and check the corners
of their box. With those digits fixed at a corner, the sign of
each combined right coefficient determines the right endpoint
that maximizes or minimizes the sum. Adding the intervals for
the groups and folded terms bounds the full integer sum. The
compiler derives the quotient width, low modulus and carry
width from those bounds and checks the CRT conditions as before.

Runs `46810396052` and `46810395748`, both attempt 1, compared
the registered compiler and grouping limited to the variable and
fixed line pairs in the zero-digit rounds. They ran revision
`67323f7a6858267131ea937185889517ada7fa3b` on the same 356-byte
SP1 proof and retained release registration. The mixed-step
fixture dropped from 11,790 to 11,780 bits at 57 rows. The full
replay saved 312 quotient coordinates and 212 carry coordinates.
It checked the complete Boolean witness and reused the 5,179-row
shape. Both jobs uploaded zero artifacts.
[Registered baseline](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46810396052/job/143218857858) ·
[Grouped line-pair bounds](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46810395748/job/143218884818)

Run `46811354135`, attempt 1, at
`e964531ed20df82609ada1a3b592a97a58b44f2f` applied grouping to
the full linked Miller steps. The mixed-step fixture used 11,756
bits at 57 rows. The archived proof passed the native verifier,
the public and assigned statements matched, and the linked
Boolean witness and mutation checks passed. The statement
digest is
`c158745c87901308609e1b82fa8a425440f08644ff0dab1ee29bf7e1a8a059ab`.
The job uploaded zero artifacts.

| Grouping scope | Witness coordinates | Quotient bits | Carry bits | Projected 16 KiB frame bytes |
| --- | ---: | ---: | ---: | ---: |
| Registered baseline | 611,194 | 41,858 | 42,427 | 10,735,282,664 |
| Mixed line pairs | 610,670 | 41,546 | 42,215 | 10,726,142,600 |
| Main Miller steps | 608,678 | 40,480 | 41,289 | 10,691,396,328 |

Grouping in the main steps saves 2,516 coordinates and projects
a 43,886,336-byte reduction at the 47-row, 11/8-chunk grid. Each
profile has 109,220 folded remainder coordinates, 5,179
quadratic rows and 8,388,608 row points. The degree-one envelope
at `2^64-2` selects 3,072 forms for all three measurements.
The narrowest statement is 89,169 coordinates above the
519,509-coordinate design point for 4,176 forms.
[Grouped Miller-step bounds](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46811354135/job/143222102648)

#### Packing exact low congruences

The compiler derives a strict signed bound `|e_i| < 2^b_i` for
each folded low residual from the digit, quotient and carry
intervals. It combines residuals in one row by weighting each
`e_i` by `2^(sum of preceding b_i)`. The absolute value of the
sum is less than `2^(sum of b_i)`. With at most 253 bits in the
row, that bound is below the BN254 scalar modulus. A zero field
sum is therefore zero over the integers. Reducing successively
modulo each `2^b_i` forces every signed residual to zero. The
compiler keeps the product budget per row and checks each high
congruence separately.

The packed layout uses a 2,047-term limit. It must stay at or
below 4,096 rows to preserve 8,388,608 row points with a
2,048-point coset. Packing reduced the row count from 5,179 to
3,839. The larger term budget also changed the variable G2 line
compiler's decomposition, which added 254 witness coordinates.

| Layout | Witness coordinates | Quadratic rows | Coset | Row points | Projected 16 KiB frame bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Grouped Miller steps | 608,678 | 5,179 | 1,024 | 8,388,608 | 10,691,396,328 |
| Packed low residuals | 608,932 | 3,839 | 2,048 | 8,388,608 | 10,695,843,208 |
| Packed low residuals with more four-bit digits | 606,062 | 4,289 | 2,048 | 16,777,216 | 10,703,723,336 |

The baseline and packed runs used revision
`a6cc37781e24d45ceee772cf00a41f885c88c703`, attempt 1, with
the same archived 356-byte SP1 proof. Its SHA-256 is
`50dd1922defb91978e9e5d199f436cf6ebcf37343bdf183260eab8bc0eb0826c`.
Both replays checked the native proof, the Boolean witness and
rejection of changed table coordinates. These plan jobs
uploaded zero artifacts. The frame estimates use the registered
47-row grid with an 11/8 chunk split.
[Grouped baseline replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46813231430/job/143228414400) ·
[Packed layout replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46813231249/job/143228413510)

Run `46813535789`, attempt 1, at
`1be4f8756eec226c7ff64d1dbba480e1cee19443` allowed four-bit
left digits for up to 31 variable operands. The same proof,
complete witness and mutation check passed. The job uploaded
zero artifacts. The statement digest is
`1fa939791ca7a93f95ca6870a44a6f80bbf659245c4c06dad9cc2e1a1c41b2c0`.
The candidate saved 1,486 quotient coordinates and 1,384 carry
coordinates compared with packing alone. It exceeded the
4,096-row threshold by 193 rows and doubled the row points.
At the registered chunk split, the 16 KiB frame projects
12,327,008 bytes larger than the grouped baseline.
[Expanded four-bit digit replay](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46813535789/job/143229425946)

Recomputing the envelope with 22/16 chunks gives 10,656,107,176
bytes for the expanded four-bit layout and 10,672,755,176 for
the grouped baseline at the same grid. The degree-one and
degree-64 envelopes still fit at most 3,072 forms for all three
layouts with either chunk split. The narrowest measured layout
remains 86,553 coordinates above the 519,509-coordinate design
point for 4,176 forms. Ciphertext sizes here are projections
from replayed circuits. A full authenticated opening of one of
these layouts with a 100-bit parameter justification remains open.

The first two revisions stopped at Go compilation. The fixes
disambiguated the compiled product count and supplied the
concrete R1CS builder type. The targeted compiler run at
`d17b6d924294c727b2eadc38b2e87fc1eac7094e`, attempt 1, checked
changed outputs, signed residual cancellation, an out-of-range
input and a residual from a later deferred callback. It also
uploaded zero artifacts.
[Product count compilation](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46812861325) ·
[Builder type compilation](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46813024674) ·
[Targeted compiler checks](https://github.com/edgepillar/zenon-btc-vault/actions/runs/46813823498/job/143230393551)

#### Projected lifting bound

A separate analysis bounds the cost of finding a short multiple in
Lemma B.9 for the profiles satisfying `128 * beta^4 < q^3` and
`60 * beta < q`. The prefix lattice and its congruence are the ones
in Lemma B.9. Reorder and normalize the input to `v[1] = 1`.
Start with the basis of the one-coordinate integer lattice. For
each extension, append the next residue `x[1] * v[i] mod q` to
each retained basis vector `x` and add the vector `q * e[i]`.
The resulting lattice contains every bounded vector of that prefix.
Its rank `r` is at most four.

Project onto `r` independent coordinate rows selected by Gaussian
elimination with partial pivoting. If the maximum absolute value on
these rows is `m`, the full vector has infinity norm at most
`(2^r - 1) * m`. Each elimination multiplier has magnitude at most
one. The pivot residuals evaluated on the vector are therefore
bounded by `m, 2m, ..., 2^(r-1) * m`. Every row is a sum of
these residuals with coefficients of magnitude at most one.

Compute a size-reduced LLL basis in the projected lattice with
parameter `3/4` and pull its vectors back to the full coordinates.
Keep the basis prefix through the last Gram–Schmidt vector with
norm at most `2 * beta`. A bounded full vector projects to a vector
of Euclidean norm at most `2 * beta`. Its last nonzero integer basis
coefficient times the corresponding orthogonal vector has norm at
most that value, so the retained prefix contains the original vector.
If four vectors were retained, the LLL inequalities would give a
projected determinant at most `(2 * beta)^4 * 2^3 = 128 * beta^4`.
That determinant is a nonzero multiple of `q^3`, since the
projected basis has rank at most one modulo `q`. The candidate
inequality rules out this case. With at most three retained vectors,
size reduction bounds every retained projected basis norm by
`4 * beta`. The coordinate comparison then bounds every full
basis entry by `60 * beta`.

At full length, return a bounded first basis vector if one exists
in that position. If its full infinity norm exceeds `beta`, its
projected Euclidean norm exceeds `beta / 15`. LLL then bounds
orthogonal norms in position `j` from below by
`beta / (15 * 2^((j-1)/2))`. For a bounded candidate, the
orthogonal coordinate in position `j` has magnitude at most
`2 * beta`. Its corresponding integer coefficient differs from
that orthogonal coefficient by at most half the sum of the
absolute later integer coefficients. Back substitution gives
absolute integer coefficient bounds below `60`, `73`, and
`97` in positions three, two, and one. Enumerating the integer
cube `[-100, 100]^3` and checking the original coordinate bounds
therefore finds a bounded nonzero vector whenever one exists.
An empty retained basis has no such vector.

The parameter checker accounts for both lifts in one reduction.
On each extension, the projected input has dimension at most four
and entries of magnitude at most `q`. The initial LLL potential,
the product of the first three Gram determinants in dimension
four, is at most `(4 * q^2)^6`. The potential is a positive
integer and a swap multiplies it by at most `3/4`. This bounds
the number of swaps by three times its initial bit length. The
count allows 256 integer operations per coordinate row for
fraction-free pivoting and the basis transformation. It allows
4,096 operations per extension for fixed-size basis operations
and 8,192 per LLL iteration for size reduction and the swap test
using determinants of order at most four. The iteration count is
at most three plus twice the swap count. The final scan allows
32 integer operations per coordinate per tuple.

The projected orthogonal squared norms never exceed `4 * q^2`
during LLL. A swap replaces two squared norms `s,t` by
`t + mu^2*s` and `s*t/(t + mu^2*s)`, both at most `s`
on a failed Lovász test. Each squared norm is a ratio of Gram
determinants and is at least `(4 * q^2)^(-3)`. A current
vector starts each iteration with norm at most `3 * q`.
Its at most three size reductions each multiply this bound by
at most `32 * q^4`. Computing the orthogonal coefficients
by Cramer's rule uses one column involving the current vector.
These integer intermediates, the fraction-free elimination minors
and the comparisons fit below 8,192 bits for BN254. The checker
charges at most `16 * 8192^2` elementary bit operations per
signed integer operation using schoolbook multiplication and
division.

At 494,000 coordinates, the three reference ranges pass the two
extra inequalities. The resulting upper count for both lifts is
`502134148676597223260160` elementary bit operations, or about
`2^78.732419`. An exact-rational prototype agreed with exhaustive
short-multiple search over 191 small fixtures, including 14 final
coefficient searches and retained rank three. This is an algorithmic
bound for the projected candidate. The runtime implementation, the
accounting for the code description, and the structured Module-SIS
analysis remain open.
[Praxis v1, Lemma B.9](https://arxiv.org/pdf/2611.28552v1#page=54) ·
[LLL basis reduction, Sections 1.4 and 1.15](https://pub.math.leidenuniv.nl/~lenstrahw/PUBLICATIONS/1982f/art.pdf) ·
[Parameter checker](../research/authorization-proof/praxis_parameter_check.py)

#### Seed expansion and one-challenge payload accounting

The BN254 encoder expands each seed and ring address with SHAKE256.
The domain string, seed, ring degree, row and column identify a
separate stream. It masks each 32-byte candidate to 254 bits and
accepts it only below the scalar modulus. In the ideal XOF model,
the accepted evaluations are independent and uniform in the field.
The invertible coset FFT maps them to a uniform ring element.

The parameter checker bounds the statistical change from truncating
that ideal rejection sampler to 128 blocks per field draw. A draw
fails with probability `(1 - q / 2^254)^128`. The union bound over
the seeded matrix and 64 draws per modeled seed query, with up to
`2^100` queries, is at most `2^-154` at the 494,000-coordinate
profile. The encoder samples until acceptance. This count covers
the stated truncation of ideal draws. A reduction still needs to
account for raw XOF queries and the idealization of concrete
SHAKE256.
[Seed sampler](../research/authorization-proof/internal/praxis/forms.go) ·
[Praxis v1, Definition 5.1](https://arxiv.org/pdf/2611.28552v1#page=27)

The ciphertext uses SHA-256 over a domain string and the encoded
target group element to derive an AES-256 key. AES-GCM authenticates
the public header as associated data. In the hybrid where the
challenge key is uniformly random and independent of the public
header, one payload of `s` bytes uses `ceil(s/16)+2` distinct AES
inputs. These are the counter blocks, the GHASH subkey block and
the tag mask block. The encoder uses a 96-bit nonce and a 128-bit
tag. For at most 16,384 payload bytes the GCM counters are distinct
from each other and from the subkey and tag inputs.

Replacing AES with a random permutation incurs the block-cipher
PRP term. Switching that permutation to a random function changes
one challenge distribution by at most
`choose(ceil(s/16)+2, 2) / 2^128`, the collision probability of the
random-function outputs. The tag mask and the payload pads are then
independent and uniform. This term is at most `10 / 2^128` for the
35-byte fixture and `525825 / 2^128` for the maximum payload. A
comparison between two messages sums the two challenge bounds.
The calculation covers a single encryption without decryption
queries. It leaves the key-derivation idealization, the concrete
AES PRP term and the use of real group encodings open.
[Payload encoder](../research/authorization-proof/internal/praxis/encrypt.go) ·
[NIST GCM specification, Section 7.1](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38D.pdf#page=23) ·
[Praxis v1, Lemma B.10](https://arxiv.org/pdf/2611.28552v1#page=55)
