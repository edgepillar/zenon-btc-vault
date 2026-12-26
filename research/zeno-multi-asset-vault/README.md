# Multi-asset Zeno vault authorization

The isolated WASM fixture binds a caller's deposit to their Bitcoin funding
outpoint and a predetermined Taproot output. The deposit asset, amount and
recipient must match when that caller consumes the one-time authorization.
The fixture's amount policy assigns one satoshi per deposited source unit.
The accepted input index is stored as the authorization marker. The deposit
remains in the contract's custody after authorization and cannot be assigned
to a second authorization by this contract.

The current fixture admits only L1 ZNN and QSR. Registration rejects any
other asset before claiming its deposit or writing the vault record.
[Canonical L1 token IDs](https://github.com/digitalSloth/go-zenon/blob/2835c436b197fece5c76adf4ba8dc1decca2e3ea/common/types/tokenstandard.go#L12-L21)

On the isolated WASM devnet, the pinned registrar assigns each Bitcoin
outpoint to one caller with fixed asset and payout terms. The registrar's
host checks the refund-key authorization against the funded Bitcoin
descriptor. Before the assignment, it also verifies a raw funding
transaction and its Merkle proof for each outpoint. The Rust verifier
checks the linked regtest headers and proof of work, the funding block and
one descendant, and the exact Taproot script and amount in the funding
output. The Rust selector compares two validated header views and requires
the recording node's branch to have the most observed work. Divergent
equal-work tips stop the operation. The fixture seeds a second isolated
Bitcoin Core node with the shared prefix and that node mines its own competing
branch. The handoff retains both views and rechecks their tips before
release. Bitcoin Core supplies the block and UTXO views. The contract refuses a
second assignment of that outpoint and claims a deposit only from the
assigned caller under those terms. It requires the resulting registration
marker before recording a payout authorization. The contract derives the
caller from the recorded depositor's L1 address. Uniqueness applies within
the immutable contract instance.

The contract's scope is the Zeno execution transition. A release verifier
must independently confirm Bitcoin funding, bind the expected owner and
network to that output, check the Taproot script and exact signed transaction,
and enforce one payout for each outpoint. A full release still needs a
qualified Settlement proof, authenticated source-chain finality and a refund
reconciliation policy for the claimed deposit.

The hosted contract check uses the Zeno SDK and executor pinned by the
[existing devnet profile](https://github.com/Zeno-L2/zeno-devnet/blob/cf1c9c0e0f0ca3b257bdbd019c5589c2c27f748f/sources.txt).
It builds the WASM and invokes it through the SDK's `zeno-exec` harness. The
test uses two callers, distinct assets and two outpoints in one transaction.
It checks both successful authorizations and refusal of altered terms,
foreign callers, repeat registration and repeat authorization. The
unsupported-asset test checks that the executor emits the exact refund to
the depositor and that a subsequent valid registration can use the same
outpoint. The `multi-asset-contract` workflow mode runs these WASM checks
with seeded admissions. It checks refusal of an unassigned outpoint,
a foreign depositor and authorization before a deposit is registered.

The `multi-asset-payable` mode uses the same freshly compiled module. The
pinned native executor replays a single nine-call proposal with two registrar
admissions, two payable registrations and five authorization calls. It checks
the two asset credits, the authorization leaves, and compatibility of the
canonical payable journal with the current module. The hosted run retains the
synthetic witness and its checksum. Live admission and proof-bearing Settlement
acceptance are separate qualification stages for this module.

The `multi-asset-payable-capture` mode deploys the current WASM and funds
two Taproot outputs with signed sponsor children on Bitcoin regtest. A
walletless node restores the checked Bitcoin tip and preflights both original
packages. The fixture stops the executor after the deployment and storage
batches have reached Settlement. It admits the same nine-call range on the
isolated devnet and selects a v3 Momentum observed by both Zenon nodes.
The native capture verifies each assigned input against that state root,
replays the accepted setup prefix and derives the pending commitment and
payable journal for the current module. The archive binds those inputs,
the cleanly stopped Zenon checkpoint and both original Bitcoin packages
with a SHA-256 manifest. The selected batch is pending at capture time.

The `multi-asset-payable-restore` dispatch checks the exact PR #48 archive
and restores its cold databases in fresh devnet volumes. It independently
replays the assigned inputs through the pinned native executor and requires
the original proposal, assignment proofs and journal bytes. The restore
runs without the executor service, proof submission or Bitcoin broadcast.
[Original capture](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15968294435-multi-asset-payable-capture.zip)

The `multi-asset-payable-guest` dispatch builds a Linux Ziren host and
guest from pinned sources for the same capture. The guest pins the current
immutable Vault WASM hash. It must reproduce the captured journal and refuse
changes to the selected input range, caller and pre-state. The artifact
records the resulting guest key, ELF digest, witness digest, journal and
host executable digest for a subsequent proof run.

The `multi-asset-handoff` mode of the
[Zeno release workflow](../../.github/workflows/zeno-release-e2e.yml)
runs the contract checks and exercises three funded Bitcoin Core regtest
vaults with deposits in the isolated Zeno devnet. It verifies accepted
Phase 1 batch entries against v3 Momentum state roots, then checks the
immutable contract and the funding-owner, registration and authorization
storage paths for each outpoint. It also checks refusal of an admission
by another account and refusal of the registrar's attempt to assign an
existing outpoint to a second caller.
The workflow captures the views as soon as Settlement includes their batch
and verifies them after finalization, within the gateway's state retention.
Bitcoin Core confirms the original sponsored Taproot spends for two vaults
within their CSV windows. The third exercises the refund path.

## Reconcile a confirmed Bitcoin refund

The third vault issues a payout authorization, then its depositor spends
the Bitcoin outpoint through its CSV branch. Bitcoin Core must reject the
refund before maturity and confirm its exact signed bytes at maturity.
Before the registrar records the refund transaction ID, the Rust verifier
checks regtest header linkage and work, funding inclusion, the registered
outpoint, six descendant blocks, and the refund block's transaction and
witness commitments. It checks the exact signed refund, the CSV leaf in the
funded Taproot commitment, and the refund key's Schnorr signature. The
contract clears the payout authorization. The depositor can record one
claim, and the registrar's separate delivery approval emits the L1
withdrawal to that depositor. The hosted handoff checks the refund state paths, relays the
outbox message through Settlement, and verifies the matching L1 send and
the depositor's confirmed receive. It also checks refusal before the refund
record, after the payout path has closed and after the deposit refund has
been claimed.

The receipt retains both bounded header views, the funding and refund
proof inputs, and the refund public key. The handoff reopens both Bitcoin
nodes immediately before recording the refund on Zenon and before claiming
the source deposit refund. Each check validates the original refund against
fresh views and accepts extensions that preserve its inclusion and burial.
The refund record binds the transaction to a Bitcoin block and a Zenon
input index. After recording, the fixture advances the observer's branch
until it overtakes the original refund branch. The live check refuses the
old evidence, and the registrar puts the claim on hold. After the same
signed Bitcoin transaction reconfirms on the replacement branch, the
registrar updates the block and revision. Claims require the active anchor
and revision. The contract keeps the payout authorization closed throughout.
The fixture also changes the Bitcoin branch after the claim finalizes.
The finalized claim has an empty outbox, and the Settlement release queue
and release counter stay unchanged while the Bitcoin proof is stale.
After the same signed refund reconfirms, the registrar approves delivery
against the recorded claim input and original transaction ID. The vault
stores the delivery input, the confirmed Bitcoin block and a SHA3-256
commitment to the claim and both checked header views. A duplicate approval
reverts. The handoff proves these leaves against the approval batch's
state root, rechecks Bitcoin before relay and release, and verifies the
depositor's confirmed L1 receive.
Delivery records the block that the registrar checked. The contract does
not compare it with the claim's anchor, which can differ after a
reorganization. Once a claim exists the contract refuses anchor updates, so
`REFUND_ANCHORS` keeps the claim's anchor and `REFUND_DELIVERY_BLOCKS` holds
the block that delivery used.
The fixture trusts the registrar's Bitcoin verification. After approval
emits the outbox message, Settlement relay and release remain available
to other senders. Recovery after approval or L1 payment remains separate.

After deploying the immutable WASM, the regtest fixture uses the funding
output's CSV refund key to sign each registration. The message commits to
both chain profiles, the deployed contract and module, the Zenon caller
and asset, the funding outpoint and block, and the exact Bitcoin payout.
Before either payout, the verifier derives the funded descriptor from
the public keys and verifies the signed message against the key in the
CSV branch. The result demonstrates control of that refund key in the
isolated release flow. Production needs admission backed by an
authenticated Bitcoin chain view and a rule covering outpoints across
contract deployments. It should also prove control of the refund key with a
BIP322 or BIP340 signature. The fixture signs a legacy ECDSA message with the
same key that the CSV branch uses for Schnorr signatures.
[Bitcoin Core signed-message verification](https://bitcoincore.org/en/doc/30.0.0/rpc/util/verifymessage/)

The resulting receipt records state proofs and regtest confirmations. The
isolated devnet supplies the Momentum checkpoints through its local RPC. This
test covers Phase 1 execution and Bitcoin release under those checkpoints.
Phase 2 validity proofs, independent Zenon consensus finality and production
release remain separate research milestones.

## Bitcoin SPV in place of the registrar

The [registrar SPV design](registrar-spv.md) maps each registrar call to the
Bitcoin evidence that a new contract version would check itself. It adds an
allocation-free verifier, tests that run it beside the Phase A verifier, and
gas measured on the pinned executor. The [SPV-checked vault](contract-spv/src/lib.rs)
is that version as a regtest fixture: it keeps this contract's rules and
replaces each registrar call with the evidence the design describes. Its
calls also accept blocks that the checkpoint has passed, so advancing the
checkpoint cannot strand an admission or a recorded refund. Its tests also run
the vault on blocks that Bitcoin Core mined and validated, including a
reorganization that moves the refund. A
[devnet workflow](../../.github/workflows/spv-devnet.yml) runs the same
lifecycle on an isolated devnet, with evidence built from a live Core node,
through to the refund received on L1. This contract and its evidence stay as
they are.

A [second version](contract-light-client/README.md) takes its place, and only
that one still gets new features. It holds a Bitcoin light client in its own
storage. Seven calls take the place of sixteen, and all of them
[fit](registrar-spv.md#a-vault-that-holds-a-light-client) the smaller inputs
that Zeno plans for its mainnet. It is a prototype.

## Recorded handoff

Attempt 1 at `69bab0e` built and tested the pinned contract, verified the
isolated Phase 1 Settlement paths and confirmed both original signed payouts
on Bitcoin Core regtest before their respective CSV refund heights.
[Hosted handoff](https://github.com/edgepillar/zenon-btc-vault/actions/runs/47414253048/job/145325636795)
· [Receipt](https://github.com/edgepillar/zenon-btc-vault/releases/download/vault-evidence-archive-2026-12-09/15884578989-multi-asset-regtest-receipt.zip)

The [technical review](https://github.com/edgepillar/zenon-btc-vault/pull/19#issuecomment-7370888078)
covered the contract source at `063eb81`. The contract directory has the
same Git tree in the recorded handoff, and the payable experiment rebuilds
that earlier, immutable revision. The [release review request](https://github.com/edgepillar/zenon-btc-vault/pull/23#issuecomment-7422600536)
covers funding ownership, uniqueness of the Bitcoin payout per outpoint and
deposit/refund reconciliation.

Run the mode on the source revision under review. Its isolated RPC node
uses the pinned node's libp2p late-join setting so it can sync from the
pillars after their scheduled transport switch. Settlement configuration
starts once the producer and RPC have crossed that height and the RPC
frontier is fresh. The Bitcoin regtest workflow also exercises the shared
Bitcoin caller with synthetic authorizations on ordinary changes.
