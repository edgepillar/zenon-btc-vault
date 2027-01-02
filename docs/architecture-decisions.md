# Vault architecture decisions

## Research branch status

- [PR #19](https://github.com/edgepillar/zenon-btc-vault/pull/19) merged the
  isolated multi-asset contract and Phase 1 handoff at `7dca093`.
- [PR #20](https://github.com/edgepillar/zenon-btc-vault/pull/20) is frozen at
  [`vault-payable-ziren-2026-12-05`](https://github.com/edgepillar/zenon-btc-vault/tree/vault-payable-ziren-2026-12-05).
  The isolated devnet accepted the seven-call batch at Momentum 140. The
  same run verified Proof B and confirmed both original Bitcoin packages.
  [Pinned run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47475563957)
- [PR #51](https://github.com/edgepillar/zenon-btc-vault/pull/51) is frozen at
  [`vault-payable-core-2026-12-10`](https://github.com/edgepillar/zenon-btc-vault/tree/vault-payable-core-2026-12-10).
  Its hosted Core proof reached the job's time limit, so the recursion and
  Groth16 handoff never ran.
  [Payable evidence](evidence-history.md#multi-asset-and-payable-evidence)
- PRs [#59](https://github.com/edgepillar/zenon-btc-vault/pull/59) and
  [#68](https://github.com/edgepillar/zenon-btc-vault/pull/68) to
  [#76](https://github.com/edgepillar/zenon-btc-vault/pull/76) added the
  SPV-checked vault: the registrar SPV design, the contract, final proofs
  below the checkpoint, blocks mined by Bitcoin Core, the relayer's evidence
  builder, a 64-block cap on each checkpoint advance, a run on the isolated
  devnet and one stored checkpoint hash per 64 blocks.
- PRs [#85](https://github.com/edgepillar/zenon-btc-vault/pull/85),
  [#86](https://github.com/edgepillar/zenon-btc-vault/pull/86) and
  [#88](https://github.com/edgepillar/zenon-btc-vault/pull/88) added a
  60-Momentum delay before a refund's delivery, the replacement of a held
  refund by a fee-bumped one, and a two-step checkpoint advance capped at 48
  blocks.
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

The [SPV-checked vault](../research/zeno-multi-asset-vault/contract-spv/src/lib.rs)
replaces the registrar's attestations with Bitcoin evidence that the
contract checks itself, so anyone may relay it. The contract tracks the
best tip by chain work and puts a refund anchor on hold when a heavier chain
drops it. Final proofs link blocks below the permissionless checkpoint to a
stored checkpoint hash, so an advance cannot strand an admission or a
refund. Its executor tests run on blocks that Bitcoin Core 32.1 mined and
validated, and a relayer can build each call's evidence from a Core node.
Others make random calls on random chains, where a miner's branch outweighs
the public one for minutes at a time: the checkpoint never leaves the public
chain, and no refund goes out that this chain does not hold.
On the isolated devnet the same lifecycle ran with evidence from a live Core
node, through a reorganization, to the refund received on L1.
It remains a regtest fixture. An advance only proposes a checkpoint, which
becomes final 30 Momentums later unless a heavier chain without it replaces
the proposal. A miner that mines `D + 1` private blocks must therefore keep
its branch heavier than every chain relayers present during that delay; the
design note prices this with the other parameters. A higher block on the
chain that holds a proposal waits out its own delay beside it, and no
proposal on that chain removes another, so a caller who cuts the chain just
above the checkpoint, or proposes just above another's block, holds back no
other move. On
the devnet, a standing relayer, running as its own process under systemd with its own
account, gas budget and webhook alerts, replaced such a proposal on a
private branch of Bitcoin Core's blocks with the heavier public chain. A claimed refund waits
60 Momentums before delivery, so relayers can present the public chain
before a forged refund pays out. A delivery from recent evidence proves the
refund in the claim's anchor and waits as long after the best tip moves to
a chain without the one before, so a branch that a relayer overtook must
hold the best tip for a whole delay again. Only the owner records a refund,
which closes the payout path. A heavier chain can also be presented without
proposing a checkpoint, and a reserve holds the first proposal's storage, so
a vault whose storage quota runs out still follows the public chain. Each
admission pays a fee for the storage that it takes. A held refund can be replaced by a fee-bumped refund of the same
output, and a hold cancels a claim, so the owner claims the re-anchored or
replaced refund again. Like the release, its admission commitment binds the chain and
contract IDs, so no other deployment accepts the same funding; a contract
test deploys the module twice and the second refuses the first's funding.
Open items include mainnet parameters, a freshness bound and running the relayer
in production. The calls need the gas of today's attested Zeno domains. On the
[domains with validity proofs](../research/zeno-multi-asset-vault/registrar-spv.md#a-domain-with-validity-proofs)
that Zeno's specification plans for mainnet, the runtime itself would have to
check Bitcoin's headers. The vault's verifier can do that unchanged, for a
sixtieth of the proving work. From 2026-12-21 the vault's contract takes no new
features: a change fixes a finding of a review or of a run on a public network,
so that the design can be reviewed as it stands.
[Design and open items](../research/zeno-multi-asset-vault/registrar-spv.md#open-items) ·
[Guide for reviewers](../research/zeno-multi-asset-vault/spv-review-guide.md)

## Fixed-recipient Bitcoin vault

The Taproot fixture uses a cooperative 2-of-2 MuSig2 key path
and a depositor-only relative CSV refund. The cooperative
transaction pays the registered recipient and carries a zero-sat
P2A anchor. A relayer uses a separate confirmed input to sponsor
the TRUC package, and has to repeat it until the package confirms.
The release check also verifies the funding outpoint and the block
that confirmed it before enforcing the CSV cutoff.
[Withdrawal policy](withdrawal-policy.md#taproot-regtest-profile)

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
adaptor operations and nonce handling. A signer begins a payout only as its
`payout-policy` file allows: the file, which its operator writes for the agreed
swap, names the vault output, its value, the recipient's script and the delay of
the depositor's refund, and without it the signer refuses to begin. Since the
release spends the whole output, the value check also fixes the payout amount.
No policy can allow more than 1 BTC. That limit is a constant of the signer, not
a setting, because the prototype has neither a constant-time backend nor an
audit; raising it is a code change to review with both. The Lane A regtest
writes the file for both parties and checks that each refuses a spend of another
value or to another address. The counterparty keeps the adaptor secret only in
process memory. If its signer stops after the Zenon lock exists and before both
have signed, the swap cannot complete, and both sides recover through the CSV
refund and the PTLC reclaim after their timeouts. In the Lane A regtest the
counterparty runs as its own [party process](../lane_a/peer.py), which the
depositor reaches only over mutual TLS 1.3. The connection offers only the
signing round: the public key, `begin`, `sign`, `combine` and `discard`. Only
the counterparty's operator can create the secret, adapt or abort, and the
regtest checks that the connection refuses those requests. Each party has a
self-signed certificate and accepts only the other's exact certificate, and
outside loopback a party refuses to listen without them. The party serves one
peer connection at a time and closes one whose next request is not whole within
five minutes, so neither a stalled peer nor one that drips single bytes can hold
it for good. A newer connection of the peer ends the older one, since a network
that breaks off says nothing, and a party that gets no answer within a minute
asks again. A connection authenticates beside the one being served, within ten
seconds, so a stranger does not take the peer's turn. The party holds at most
sixteen connections, since the peer could otherwise open so many that the
party's program can no longer reach its own nodes. A flood of connections from
strangers still needs a firewall. In CI the counterparty is
[another system user](../.github/scripts/lane-a-peer-host.sh) with its own copy
of the signer, its own keys and its own network namespace, and the two parties
meet over a virtual link. They exchange only their certificates, and each run
checks that neither can read the other's private files. They still share a
kernel, unlike in a [swap between two machines](lane-a-two-machines.md). The
[Signet pilots](lane-a-signet-pilot.md) ran the Bitcoin leg on the public Signet
on 2026-12-21 and 2026-12-22, all but the first over this connection, against an
isolated Zenon node; a public Zenon network remains open. Each signer writes a
durable marker for every public nonce it publishes or accepts, and the prototype
never deletes them. A long-running signer must keep the markers for as long as
it uses the signing key.

The signer also enforces four things that a careless or hostile coordinator
could otherwise get wrong:
- **The vault's script tree.** Each signer builds the only allowed tree itself,
  one leaf with the depositor's refund key and the agreed delay, and refuses a
  vault whose output key does not match. It once took the tree's Merkle root
  from the other side. A root can hide a second leaf that the depositor can
  spend at once. The depositor could then take the BTC back as soon as the
  payout reveals the scalar, and the ZNN as well.
- **The order of the partial signatures.** The depositor extracts the scalar from
  the final signature with the adaptor signature, which takes the counterparty's
  partial signature. So its signer holds its own partial back until the
  counterparty's has verified. The counterparty may give its own first, since
  only it can complete the payout.
- **A durable adaptor signature.** Before the depositor's partial leaves, the
  signer writes the adaptor signature to its private directory. The extraction
  reads that file, so a depositor that stops after signing still claims the ZNN.
  It must keep the file until the vault output is spent, for a discarded round
  too.
- **A lock for one swap.** A Zenon lock names an address, an amount and a point,
  but no vault. A counterparty that used one secret in two swaps with the same
  depositor could show both the same lock and take both vaults for it. So the
  counterparty offers only a base point. Both signers derive the point of the
  lock from it and from the depositor's signing key, which is new in each swap.

`libsecp256k1-zkp` has no tagged release and uses a different adaptor
construction, so it cannot replace the prototype backend as a drop-in.
[Lane A adaptor backend](#lane-a-adaptor-backend) records the evaluation.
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

## Lane A lock order

Once the depositor has given its partial signature, the counterparty alone
decides when to complete the payout. The Zenon lock must therefore outlast the
depositor's Bitcoin refund. If it expired first, the counterparty could reclaim
the ZNN and, until the refund confirms, still take the BTC. The regtest shows
this in its `late_completion` scenario: Bitcoin stalls, the locker reclaims,
and the late payout then confirms.
[Scenario at `5c36a5c`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50928945930)

The checks before the payout's completion do not cover this, because the
counterparty runs them. So the depositor now checks the order itself
[before it signs](../lane_a/timing.py). It counts the blocks
until its refund is mature, adds blocks for inclusion and confirmation, and
asks how long they take in all but a small share of cases, if blocks arrive
independently at a slow average rate. The lock must run longer than that and
the time for a late Zenon claim.

Lock length needed at the funding block, for a refund that confirms in one of
its first three valid blocks, a quarter of an hour for the claim and one late
case in a million:

| CSV delay | Block every 10 minutes | Block every 20 minutes |
| ---: | ---: | ---: |
| 6 blocks | 5.1 hours | 10.0 hours |
| 36 blocks | 12.7 hours | 25.2 hours |
| 144 blocks | 35.4 hours | 70.5 hours |

Before that it checks the lock's terms against the swap's: the amount, the
token, its own address as the recipient, and the point whose scalar the payout
reveals. A lock that differs in one of them pays the depositor less than it
signed for, or nothing. The point belongs to this swap alone, so no lock counts
twice.

The lock must also be buried. A Zenon node drops up to 30 Momentums to follow a
longer chain. If the depositor signed under a younger lock and the chain
dropped it, the counterparty could spend the same ZNN elsewhere on the other
branch and still complete the payout, as the regtest's `lock_rollback` scenario
shows. So the depositor waits for 31 confirmations, about five minutes, which
its own node no longer undoes. That is the node's rule and no proof of finality:
producers who control the chain together could still leave that node on a branch
that the others abandon.
[Scenario](../tests/regtest_lane_a_adaptor.py)

The vault has to be buried too. If a longer chain dropped its funding, and no
block took that again before the lock expires, the counterparty could reclaim
its ZNN and complete the payout afterwards. So the depositor signs at the
confirmation that the counterparty waits for as well before it sends the payout,
the second one in the fixtures. A chain that drops more blocks than that can
still cost it the vault, if places have become so dear that the funding stays
out. The program does not raise the funding's fee, but the operator can.
[How](lane-a-two-machines.md#if-a-longer-chain-drops-the-funding)

The program reads the lock before and after its look at Bitcoin. It has to be
the same lock both times, and the time of the second look counts. The Zenon
chain may go on in between. An earlier version asked that both looks fall into
one Momentum. With a Bitcoin node that took three seconds for an answer, none of
137 random swaps came to a payout then.

The check of the order is a probability, not a guarantee. The depositor must
also stay online, send its refund at maturity with a fee that confirms, claim
the ZNN as soon as a payout appears in the mempool, and claim it again if the
Zenon chain drops the claim. A longer lock costs the counterparty time, since
its ZNN stays locked if the swap fails.

## Lane A disclosure

Completing the payout makes the secret public. The depositor can read it from
the mempool and claim the ZNN at once, and from then on it gains if the payout
does not confirm before its refund matures. So the counterparty makes three
checks before it completes the payout:

- **Its Bitcoin node has the latest block.** After an outage a node still shows
  the chain of that time, in which the refund can look hours away. So three
  peers must have shown the node the same chain, and most must not know a longer
  one. Only peers that the node chose itself count.
- **The funding is buried.** The depositor controls the coins that paid the
  vault. If the funding block left the chain after the disclosure, it could spend
  them elsewhere and keep the ZNN as well. The fixtures ask for two or three
  confirmations.
- **The payout fits before the refund.** Its planned blocks for inclusion and
  confirmation must end before the refund can enter a block. By the
  [node's estimate](#lane-a-operators), a place in them must cost at most half
  of the vault.

From then on nobody else may be able to hold the payout back. It pays no fee
itself. Its only output is the counterparty's, and a fee child that spends this
output pays for both. The child of anyone else would need the counterparty's
key, and both signers refuse a payout with another output.

An earlier form had an anchor that anyone may spend, as in the
[Taproot profile](withdrawal-policy.md#taproot-regtest-profile). There the
depositor could put a child of its own in the place of the counterparty's and
then spend that child's coin elsewhere. In the regtest the payout stayed in the
mempool without any fee, and two blocks passed without it until the first child
was sent again. No fee is high enough to prevent that.

If the payout is still unconfirmed when the refund matures, the counterparty can
lose the vault. Against an ordinary refund of 129 vB the payout and its child,
with 222 vB, need 1.7 times the fee. But the depositor signs the refund alone
and can give it a large and cheap child, which the payout then has to outbid
too. In the regtest a refund of 1,000 sats with such a child kept out every
payout that a vault of 5,000 sats can pay for, and a block took the refund
alone. So the payout has to be in a block before that. Four blocks remain after
its first sending, or three if the depositor signs as late as it can. With each
of them that leaves the payout out its fee at least doubles, unless they come
within seconds of each other. For the last one it offers a third of the vault at
least, and at most all of it but the 330 sats of the least output.

The depositor could also buy these blocks. It has the ZNN as soon as it sees the
payout, and gains the vault if the refund comes first. What all the places in a
block cost does not depend on the vault, so for a large one that would pay. In a
regtest with a vault of 1 BTC the payout once offered up to 8 sats per vB, and a
depositor that offered 5 percent more would have gained a quarter of the vault.
The payout's offers therefore follow the vault: a third of it for the last block
before the refund, and a third of that with each block more. A block has room
for some 4,500 payouts, so the places in all of these blocks cost about 2,200
times the vault. With four blocks left the first offer is one part in 81 of the
vault, and with three one in 27, unless the agreed rate asks for more.

The depositor could also pay miners for leaving the payout out. Its refund's fee
can be nearly the whole vault, and that costs it no more than an honest swap. A
miner that takes the third for the last block does better than one that waits
for that fee, unless it finds more than every third block. The offers before
that rise threefold for the same reason. A miner that leaves the payout out of
its block gives up that offer, and gets the next one only if it finds the next
block as well, so it gains only if it finds more than every third block.

[A model](../research/lane-a-fees/waiting.py) follows what each mining pool does
if all of them look ahead. Two versions of 23 December 2026 offered a quarter of
the vault for the last block, and each offer before it was first a sixteenth and
then a quarter of the next. In the week before, the largest pool had found a
little more than every fourth block. With the pools of that week those offers
would have cost an honest counterparty 7 to 20 percent of the vault on average,
and a hostile depositor's refund would have come first in 14 to 24 percent of
the swaps. With the present offers nobody waits, up to a pool with a third of
the hash rate, and an honest counterparty pays the first offer: 1.2 percent of a
large vault, or 3.7 percent if the depositor signs so late that three blocks are
left. Against a larger pool, or several that act together, the third does not
help.
[Report](../research/lane-a-fees/report.txt)

A deeper funding and more time for the payout need a longer CSV delay, and that
needs a [longer Zenon lock](#lane-a-lock-order).

## Lane A operators

Each party has a program of its own, the [depositor](../lane_a/depositor.py)
and the [counterparty](../lane_a/counterparty.py), which works with that party's
own Bitcoin node, Zenon wallet, signer and private directory. Both read the same
terms, and they meet only on the counterparty's mutual TLS port. What one says
about a chain, such as where the vault or the lock is, is a hint that the other
looks up for itself. Each builds the payout from the terms and the funded
output, so neither has to judge a transaction that the other proposes.
[Guide for two operators](lane-a-two-machines.md)

A program notes each step before it takes the next one, and after a crash it
goes on from there, with the same terms and the same Zenon account only. What is
left to do depends on how far the swap had come:

| The program stops | After its restart |
| --- | --- |
| Depositor, before it gave its signature | It takes the BTC back at maturity. |
| Depositor, afterwards | It claims the ZNN if the payout appears, and otherwise takes the BTC back. |
| Counterparty, before both had signed | The secret is lost. It reclaims the ZNN when the lock expires. |
| Counterparty, afterwards | It has kept the payout and sends it if it still fits before the refund. |
| Counterparty, while it sent the payout | The secret counts as public, whether or not the node got the payout. |

The last line marks the point of no return. Before it, a failed check ends the
swap: the counterparty deletes the payout and waits for its ZNN. After it, the
depositor may hold both the secret and the ZNN, so the payout goes out however
late it is, and the program stops only when the lock has expired unopened or the
refund is buried.

If a program's own disk is full, it can note nothing. The counterparty still
raises the fee of a payout that is out, and the depositor still claims the ZNN,
since after a restart either goes on without these notes. A depositor that
starts again without them asks its wallet whether the lock has paid it. If so,
it sends no refund and waits for the payout's block. But nothing goes out that a
restarted program has to know of, such as a refund or the first sending of the
payout. That holds only while the Zenon wallet and Bitcoin Core have room. The
wallet writes each block before it sends it, and Bitcoin Core shuts down when
its disk runs low. In the [guide](lane-a-two-machines.md) they share the
program's disk, so when it is full, the operator has to make room and start the
node again.

The key of the refund is only in the depositor's Bitcoin wallet
`depositor-refund`, and the key of the payout's output only in the
counterparty's `counterparty`. Without it a program that starts again could not
bring back the BTC or raise the payout's fee, for one because the operator has
named another node. A depositor that has not signed yet stops then. Later both
programs say what is missing and go on, since the ZNN do not depend on that key:
the depositor can still claim them, and the counterparty gets them back once the
lock has expired. They never make such a wallet again, because an empty one
would take the name from the copy that the operator restores.

A program ends once its payout or its refund has the confirmations that the
terms ask for, one and three in the [guide](lane-a-two-machines.md). A longer
chain can still drop that block. The transaction then waits for a cheaper time,
or for its operator if a full mempool has dropped it as well: started again with
`--resume`, the program sends it again at the fee that blocks then ask for.
Until then a dropped payout can lose against the depositor's refund once that is
mature, and more confirmations for the payout would need a longer CSV delay. The
random swaps drop blocks also after a program has ended.

The payout starts at the agreed rate, or with its
[share of the vault](#lane-a-disclosure) if that is more, and the refund starts
at twice the agreed rate. If the party's node expects that a place in the
planned blocks costs more, the transaction starts with that instead. When this
first fee would take more than half the vault, the counterparty does not send
the payout.

A node has two estimators for that price. One looks at past blocks and learns of
a jump some five blocks later. The other looks at the mempool, which seems cheap
when a block has just emptied it. Unless a program asks for one of them, the
node answers with the lower one. In a regtest with full blocks a place cost 9.6
sats per vB after a jump, and the node's answer was still 1.7. An earlier
version relied on that answer. A depositor could hold its signature back until
such a jump, and then the payout stayed out of all three blocks that were left.
So the program asks for both and takes the higher one. After a fall it can pay
too much for some hours, but not more than the price was before.
[Check on a real node](../tests/regtest_lane_a_fee_jump.py)

Fees rise when blocks pass without the transaction. Each doubles, or follows the
node's estimate if that is higher, when a block from after its last sending
leaves it out. The payout also offers a [share of the vault](#lane-a-disclosure)
at least, and does not wait for a block when a place costs a quarter more than
its last offer. The limit is half the vault. A node that was away reads many
older blocks in a row, and those do not count. If the node has the payout no
more, because its mempool is full or because the [refund](#lane-a-disclosure)
pays more, the program does not wait for a block and doubles the fee at each
look. Both fees come out of the vault, so the counterparty needs no bitcoin of
its own.

Both programs tell by the machine's clock whether a block is newer than their
last offer, and the depositor whether the last hour has come. So neither begins,
locks, signs or reveals the secret while that clock and the newest Momentum are
more than two minutes apart. Before, a counterparty whose clock was two hours
ahead never raised its payout's fee, and lost both sides in one of 800 random
swaps with a hostile depositor. A depositor whose clock was two hours late
missed the last hour, and lost both sides in one of 1,200. Its clock can also
fall behind after the signature. For the last hour it therefore goes by the
Zenon chain's time if that is later.

The counterparty could try to shut the refund out. It holds the payout back
until the refund opens, and then gives miners one with a child of 1,000 vB, the
largest that nodes relay. If that child pays more than half the vault, their
nodes refuse a refund of half the vault, although it offers far more per vB.
Should no block take the payout before the lock expires, the counterparty
reclaims the ZNN and has both sides. Three rules stand against that:

- **The depositor sees the payout.** Beside the refund its own node would refuse
  the payout, which pays less per vB, and the program would not notice that the
  secret is public. So it has the node count the refund as one that pays
  nothing. The node then takes the payout from any peer that has it, and the
  depositor claims the ZNN. A payout that comes while the program makes its
  refund must not get lost either. So the program looks for it once more right
  before it sends the refund, and asks the node for a copy of the payout, for
  the refund and for the count in one request.
- **The vault is large for the price of a place.** The depositor signs only while
  a place for the payout with the largest child costs at most a quarter of the
  vault. If the price stays, a payout that keeps out a refund of half the vault
  pays twice what a place costs. It is soon in a block, and reveals the secret.
  The program looks at the price before it pays for the vault, and again before
  it signs.
- **The refund has the last word.** If half the vault was not enough although a
  place costs less, it offers all but the least output in the last hour before
  the lock expires. A payout that outbids this is in a block by then, unless the
  price has risen almost fourfold.

One case remains. The price has risen that much and stays there for hours, the
payout pays all but the least output, and the depositor does not see it: no peer
of its node has it, or the node was down when they heard of it or has crashed
before the program looked. Peers do not tell a node about an old payment again.
Then the depositor loses the vault. The counterparty has its ZNN back and little
of the vault, unless it can mine a block itself. An honest counterparty can end
there too, if the whole vault does not pay for a place until the lock has
expired. Its outcome then names the payout, and the operators have to settle
that. It leaves the payout out only once the depositor's refund has taken the
vault and is buried.
[Check on real nodes](../tests/regtest_lane_a_shut_out.py)

These rules need a depositor that stays. One that is away until the last hours
starts with an ordinary fee and doubles it like any other. It cannot tell a
hostile counterparty from an honest one that has stopped, and its refund stays
valid after the lock has expired. An earlier version offered almost the whole
vault once a block had left out the refund of a depositor that came back late.
In a [simulated market](../tests/test_lane_a_world.py) that cost one in seven of
those that had been away for a day their BTC, with honest counterparties.

A child of fixed size would narrow that further. Both parties would sign it in
advance, once for each fee, and the payout's output would let the counterparty
spend it alone only after a block. The package would then have 222 vB instead of
1,111, and a refund at 1.7 times the price of a place would win. That takes
about a dozen more signatures for each swap, and the prototype does without it.

The program remembers a payout that its node has shown it. If its Zenon node is
down at that time, it sends the refund when that opens, and still claims the ZNN
once the node is back. When the ZNN are in the depositor's account, it sends no
refund any more, also after a crash.

A claim can reach the network although the node fails before the wallet knows.
So when a block holds the refund, the program still asks what became of the
lock. While that is open an earlier claim can come through, and the program
waits, at the longest until the lock expires. If the ZNN have come as well, the
outcome names both, and the operators have to settle that.

The other way round, a depositor that is away until the lock has expired leaves
the ZNN there, although a block holds the payout. Only the counterparty can take
them back then. Its program does that, also when it is started again later, and
its outcome names the payout.

A party's Bitcoin node can also restart while the program runs. The program then
waits until the node is ready. The node may have lost its last blocks and its
mempool, and it does not tell its peers about the transactions that a wallet
gives back to it. So the program hands the node its funding, refund or payout
again until a block holds it, and the funding also when a longer chain lacks that
block.
[Check on real nodes](../tests/regtest_lane_a_own_node.py)

Before a party signs or reveals the secret, its node has to know the latest
block. The peers that the node chose itself decide that: most of them must not
have shown it a longer chain. The node's own count of headers says nothing. On
Signet anyone can make the header of a block that does not exist, because the
signature that such a block needs is in the block and not in the header. One
such header would stop both parties. If a node restarts after it has got one,
its new peers have nothing to tell it before the next block. The program waits
that long, and the swap can end in the refund.

A party that comes back after days may have a node that has pruned the blocks
since the funding. As long as the vault is unspent it does not need them, and
takes its refund or reclaims its ZNN. Its wallets have to see the blocks before
the node prunes them, or the node cannot open the wallets any more. So it opens
them at each start.

The [regtest](../tests/lane_a_operators.py) connects three Bitcoin nodes: one
mines, and each party has one, the counterparty's as the other user in the other
network namespace. It cuts a party's power after its
[Zenon wallet](#lane-a-zenon-wallet) has acted and before the program has the
answer: the counterparty's when it has locked the ZNN and before it sends the
payout, the depositor's when it has claimed the ZNN. The party's Bitcoin node
ends as abruptly as its program. The node of each party also restarts under a
running program, before the refund and before the payout's fee is raised. In
that swap others offer more than the payout and fill the blocks, until it
outbids them with twice the fee. Each time both parties end with what their
outcome says, to the sat. Cases that real nodes cannot be made to show on
demand, such as a hostile answer or a reorganization between two looks, run
against [nodes in memory](../tests/lane_a_fakes.py).

Random swaps run in a [small world](../tests/lane_a_world.py) with a clock of
its own, a price for a place in a block, and nodes that tell each other what
they have. In [one kind](../tests/test_lane_a_world.py) both programs, their
nodes and connections fail, a Bitcoin or Zenon node loses its network and goes
on to show an old chain, prices jump, mempools are full, and both chains drop
their last blocks. Two miners find a block at the same time, and until the next
one decides, each node has the one that came first. A program can also die just
before or after anything that it does with its node, wallet, signer or record,
and so can the honest one against a hostile party. In two thirds of the swaps a
block or a longer chain also comes between two questions that a program asks its
node. In half of them a node takes half a second or three seconds on average for
an answer, and everything else goes on meanwhile. The times in the blocks are as
rough as real ones in half of the swaps, and the parties' clocks are some
seconds off, and now and then hours. The terms ask for one confirmation or three
of the refund, and for one or two of the payout. In the end both parties must
have exchanged their sides or kept them. In a third of the swaps a longer chain
drops the block with which a program had ended, just when places become dearer,
and its operator starts it again. In another the machines are off for up to a
day and a half, a longer chain often drops the vault just after the payout was
sent, and nobody may pay miners much more than a place costs. In two others one
party is hostile from the moment when both have signed. A counterparty gives
what it can sign to whom it likes, when that hurts most, while the price rises
up to fourfold, and up to tenfold where a miner's node is the depositor's peer.
A depositor waits with its signature for a jump of up to sixtyfold, of which the
nodes' estimators learn as late as real ones. The other party must keep one
side. The programs from before the last of the rules above lose about one in 25
of the swaps with a hostile counterparty. CI plays 1,000 swaps of each kind,
always the same ones. On request it plays 40,000 others of each. The first
600,000 of those showed two gaps: a depositor whose claim had come through while
its Zenon node failed told only of its refund, and a counterparty left its ZNN
in an expired lock when the depositor had been away. Nine more ended in a way
that the tests had not foreseen. Five never began, because blocks came too
quickly. In one, three blocks within seconds let the refund open before the
payout could raise its fee. In the other three the depositor lost both sides, in
the case that remains above. The next 1.2 million showed no gap in the programs,
only cases that the tests had not known, such as a longer chain that drops the
block of a payout after its program has ended. In January 2027 the world learned
to drop a young vault and a young lock and to let blocks race. It then showed
that the payout's fee doubled while no block held the vault, and that a block
whose time was wrong could keep its last raise back. Both are fixed.

The rules of a mempool and of a block are ours in that world. So the three kinds
with two honest parties also run on [real nodes](../tests/lane_a_core_world.py)
of Bitcoin Core with the parties' real signers: one node for each party and one
outside that makes the blocks. The world carries transactions and blocks between
them, sets their clocks and kills them, and it still sets the price of a place,
for which regtest has no market. Sometimes a node loses its disk, and another
one gets the
[copies of its wallets](lane-a-two-machines.md#if-a-program-or-a-machine-stops),
now and then only once the program runs again. Half of the vaults hold 9,000
sats, as in the guide, and can hardly pay for a place. At the end the wallet of
the party that has the BTC must be able to spend it. CI plays 60 of these swaps
with each change and 9,000 others on request. Of the first
[83,707](evidence-history.md) all but 109 ended as the rules say, and those 109
stopped over faults of the test itself. They also showed that a node which gave
no answer for a moment could end a program, that a depositor which died after
its first request could not begin again, and that a signer which died while it
wrote its key could not start again. All three are fixed.

On the public Signet the programs have been through a swap in which
[both restart](lane-a-signet-pilot.md#sixth-pilot), one that ends in the
[refund](lane-a-signet-pilot.md#fifth-pilot), and one
[between two machines](lane-a-signet-pilot.md#seventh-pilot).

## Lane A Zenon wallet

Each program starts its party's
[wallet](../research/lane-a-ptlc/wallet/main.go), which signs with a Zenon key
file and asks the party's own node over JSON-RPC. It uses internal packages of
go-zenon-v1, so it is built inside the pinned checkout. It refuses to sign for
Zenon's mainnet. Only one wallet at a time uses a key, since two would take each
other's place on the account's chain, so a party needs a key for each swap that
runs at the same time.

After a crash a program asks for the same operation again. A second lock would
tie up the same amount once more until it expires. So the wallet writes every
block to a private directory before it sends it, and before it signs another it
looks for those that it has:

| The wallet finds | Then |
| --- | --- |
| One of its blocks on the account's chain | It waits for the contract's answer. |
| One that is still pending, though five Momentums have left it out | It signs the same call for the place of the account's first pending block. |
| One that still fits on top of that chain | It sends the block again. |
| None of these, because another block has the place | It signs a new block. |

No chain can hold both the new block and an older one. A block names the one
before it, so the new block brings along the chain below it, which has none of
the older blocks, and an older block cannot name a newer one. The exception is a
call that the contract refused, such as a reclaim before the lock's expiry. The
wallet may make that call again, since a lock can be closed only once. It does
not repeat a lock that the contract refused. If the chain has lost several
blocks of the account, the lowest one comes back first, whatever it was for.

A node can be down, behind its chain or in the middle of a reorganization. The
wallet then says that it cannot tell, and the program asks again. It says the
same of a lock whose place is taken by a pending block, since the network may
still prefer the lock. What cannot wait on the Bitcoin side goes on without it:
the depositor takes its BTC back at maturity, and the counterparty raises the
fee of a payout that its node has taken. But the depositor pays for the vault
only when its Zenon node is up to date, and the counterparty listens only when
its wallet holds the ZNN.

A node that is stopping, or changing to another chain, refuses blocks that it
would take a moment later. So a refusal is final only if the node refuses again
on a longer chain. Before that the wallet neither gives up nor says that there
is no lock. And it says so only once the chain is 31 Momentums past what rules
the lock out: another block in its place, or the contract's refusal. A longer
chain could bring the lock back until then, as it could take away a lock that is
less deep.

The ZNN can also come without the wallet's own call. Anyone who knows the secret
can have the contract pay the depositor, and the contract then refuses the
depositor's call. After a reorganization the contract can have answered the same
call with another payment, and what the wallet received before is worth nothing.
So the wallet looks in the contract's blocks for the one that paid the lock out
to its account, before it makes a call and after a refusal, and receives that
payment. The program asks it once more when the lock has been gone for 31
Momentums.

When the chain drops the Momentum that a pending block builds on, the block can
never be included. go-zenon-v1 lets go of it since v1.0.0-rc1, and the wallet
makes the block anew. An older node keeps it and includes no later one of the
account. The wallet recognizes this too, and signs a block for the same place
that pays more plasma, which the node prefers.

Where the account lacks plasma, the wallet works for it. A request takes that no
longer than a minute, and the next one goes on with the search, so that the
program can look after its refund in between. If the price has risen when the
work is done, the node refuses the block. The wallet then tries the best nonce
that it has found so far, which is often still good enough. Others can raise the
price again and again, so a refusal for the price alone is never final. A block
that has become too cheap during a crash could still appear once the price
falls, which may never happen. So the wallet signs the same call again for the
price of the day, also if the program only looks for its lock.

A Momentum has room for a certain amount of plasma. A full one takes the blocks
first that offer the most for what they cost, and with Dynamic Plasma the lowest
price rises after it. So a block that offers no more than the lowest price can
wait for ever: each time the price has come back down to it, others fill the
next Momentum. A counterparty could do that on purpose until the lock has
expired, with QSR that it only fuses and later takes back. What a block uses of
the account's fused plasma is free again as soon as a Momentum holds it, so the
wallet saves none. It offers what its party has fused, but for as much as one
more block needs, if that leaves twice the lowest price. Where others keep out a
block and the next one in its place too, each later one does more than twice the
work of the last. Each test run compares such offers with the node's own price
rules in 4,000 random cases. In a test other accounts fill every Momentum in
which a place is cheap. While the wallet offered the lowest price, a call took
12 to 135 Momentums there. Now it takes two or three
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53041595763)).
Where the account's own plasma is not enough, it is a matter of luck: the call
took 27 Momentums in the median of 180 runs, and 302 at most
([runs](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53064668353)).

But a depositor cannot rely on work for its claim, which has to be on the chain
before the lock expires. With Dynamic Plasma whoever buys much work raises its
price for everybody. By our estimate a few dozen graphics cards could make the
work for one claim take half a day on a processor core. So the depositor pays
for the vault and signs only while its account has twice the plasma that a claim
costs at the time. Only the QSR that the party itself has fused counts for that.
Anyone can fuse some for an account and take it back later, just when the claim
needs it. Anyone with enough fused QSR can also raise the price of plasma, or
fill the Momentums. With the node's default limits it takes some 2,000 fused QSR
to fill one at the lowest price, and as many times that as the claim offers. On
a public network an operator would fuse much more, and ask for a larger margin
in the [configuration](lane-a-two-machines.md).

A node sends a block to its peers when it gets the block. Before go-zenon-v1's
v0.1.0-rc2 that was the only time. If the node had no peers at that moment, the
network did not hear of the block later either, and the node refused to take it
a second time. This could cost the depositor the whole swap: its unlock would
wait until the lock has expired, while its signature pays out the BTC. Since
then a node sends a block again when six Momentums have left it out. The wallet
does not rely on that, and replaces a block that five Momentums have left out.
The new block takes the place of the account's first pending one, because the
network may lack that one too, and it goes to the peers that the node has by
then. If a longer chain brings an older block for a lock back, the lock has
another ID. A counterparty that has nothing to reclaim under the ID that it
knows asks its wallet for the lock with its point.

The [wallet's tests](../research/lane-a-ptlc/lane_a_wallet_test.go) kill it just
before and just after the node gets each kind of block, keep the node's answer
from it, start the node again without its pending blocks, give it blocks while
it has no peers, have it refuse one, open a lock in the wallet's place, and roll
the chain back below a confirmed lock, a pending unlock and a payment. Each
request still ends in one lock or one payment. In
[random worlds](../research/lane-a-ptlc/lane_a_worlds_test.go) both parties ask
their wallets at the same time, and all of this can happen between any two
answers of the node, also in Momentums that others fill, or while each party's
own node leaves the network and loses its last Momentums. What the wallets said
then has to agree with the chain. 24,000 such swaps passed in
[one run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53107216436),
in a third of them with a node for each party. In the operators' regtest each
party has such a wallet with its own key, and a Zenon node of its own. A third
node makes the Momentums, and only through that one do the parties' nodes know
the network.

Four swaps also run on a [private network](../tests/lane_a_zenon_daemons.py) of
go-zenon-v1's own daemon, `znnd`. One makes a Momentum every ten seconds, as the
public network does, and each party runs another as its own user. The
[genesis file](../lane_a/private_zenon.py) activates the PTLC contract, holds
the counterparty's ZNN and fuses the QSR for both parties' plasma. Its other
rules are those of Zenon's
[public testnet](https://testnet.zenon.info/llms.txt), such as Dynamic Plasma.
The testnet runs the same daemon but has no PTLC contract yet, so the swap
cannot run there. A daemon that loses its peer looks for it again by itself. A
scenario that kills a party's program kills its daemon too, and both go on from
what is on their disks. In another swap each party is offline for a minute, from
just before its wallet signs the lock or the unlock. Its daemon takes that block
but cannot pass it on, and gives up its silent peers. Back online it finds the
network and catches up, the wallet replaces the block, and the swap goes on. In
the last one the depositor takes its refund and the counterparty its ZNN. Its
lock takes ten minutes to expire and not twelve hours as on the tests' nodes,
because here nobody can skip that time.

CI runs all of this with the release candidate v1.0.0-rc2 of 1 January 2027. The
one before it, v1.0.0-rc1 of the day before, was the first of go-zenon-v1 in
Zenon's own repository, `zenon-network/go-zenon`. Until then CI ran v0.1.0-rc2
from the repository in which go-zenon-v1 began, and the Signet pilots ran the
older `124b4ced`. With each candidate all of these swaps passed on the day it
came out,
[the first](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53022737538)
and
[the second](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53185595819),
and so did one between two machines, with
[the first](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53023872056)
and
[the second](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53186179241).

## Lane A adaptor backend

This section evaluates `libsecp256k1-zkp` as a candidate for the
constant-time backend required in
[Verification and dependencies](#verification-and-dependencies).
`BlockstreamResearch/secp256k1-zkp` publishes no releases or tags, so the
evaluation pins `master` commit `a2c9ab3` of 2026-11-20. No maintained Rust
binding exposes its MuSig2 adaptor functions. `secp256k1-zkp 0.11.2` has
no MuSig2 module, and `secp256k1 0.33.1` binds the upstream module, which
has no adaptor support. The test-only `zkp-crosscheck` feature compiles
the pinned C source behind a minimal FFI layer. The Lane A PTLC workflow
runs it against the same commit.

At that commit the `musig` module covers key aggregation with a Taproot
tweak, nonce generation, nonce processing with an adaptor point, partial
signing and verification, adaptation and secret extraction. It has no
pre-signature check for an observer, which the CLI's `verify` and
`extract` requests perform. Its extraction does not compare the secret
with the adaptor point.

On four fixed vectors both backends derive the same output key, public
nonces and aggregate nonce, and both reveal the same secret. Signing
differs. zkp adds the adaptor point to the first aggregate nonce before it
hashes the nonce coefficient, and `musig2 0.4.1` adds the point afterwards.
The partial and final signatures therefore differ, although both final
signatures are valid BIP340 signatures. A `musig2` signer rejects a zkp
partial signature. zkp adapts and extracts from the CLI's pre-signatures,
the CLI's `verify` and `extract` requests accept zkp results, and both
backends refuse a wrong adaptor point.

| Property | `musig2 0.4.1` with `secp 0.7.0` | `libsecp256k1-zkp` at `a2c9ab3` |
| --- | --- | --- |
| Constant time | Secret operations call libsecp256k1 v0.6.0 through `secp256k1 0.31.1`. No constant-time test covers the Rust protocol code. | Its CI runs constant-time tests under Valgrind for nonce generation, partial signing, adaptation and extraction. |
| Secret zeroization | Secret scalars are `Copy` and `SecNonce` is `Clone`, with no erasure. The CLI keeps its own secret bytes in `Zeroizing` buffers. | Internal secrets are cleared. Signing erases the secret nonce, and nonce generation erases the session randomness. |
| Nonce handling | BIP327 generation. The CLI adds the 33-byte adaptor point as extra input and journals each public nonce it publishes or accepts. | BIP327 generation with an optional 32-byte extra input. Signing erases the secret nonce, so its reuse fails in process. Durable reuse protection stays with the caller. |
| Audit status | No published audit found. | No published audit found. Open PR 330 would move the adaptor functions into a separate experimental module. |

Recommendation: keep `musig2 0.4.1` as the CLI backend, because
`libsecp256k1-zkp` cannot replace it as a drop-in. A switch changes the
signing construction for both parties at once, needs project-owned unsafe
bindings to an untagged commit, and depends on an adaptor API that may
move. zkp has the stronger constant-time and erasure evidence for the
secret-dependent steps of a production signer. Revisit it when a tagged
release or a maintained binding exposes the adaptor API. Public checks
such as `verify` and `extract` can stay on the existing code, which
accepts zkp results.
[Cross-check](../research/lane-a-adaptor/src/zkp_crosscheck.rs)
· [Pinned MuSig2 API](https://github.com/BlockstreamResearch/secp256k1-zkp/blob/a2c9ab39ce6125a707bba7a69aac66da275b344e/include/secp256k1_musig.h)
· [Constant-time tests](https://github.com/BlockstreamResearch/secp256k1-zkp/blob/a2c9ab39ce6125a707bba7a69aac66da275b344e/src/ctime_tests.c#L278-L350)
· [Adaptor API split](https://github.com/BlockstreamResearch/secp256k1-zkp/pull/330)
