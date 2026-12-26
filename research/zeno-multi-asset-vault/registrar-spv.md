# Bitcoin SPV in place of the vault registrar

The [multi-asset vault](contract/src/lib.rs) accepts every Bitcoin fact from
one `REGISTRAR` account. Funding admission, refund recording, refund
re-anchoring and refund delivery all rest on the registrar's own Bitcoin
checks. This note designs a contract version that checks the same facts from
Bitcoin evidence. It also records a prototype verifier, its tests, the gas it
costs on the Zeno executor, and a vault contract that uses it. The vault is
built with the Zeno sources that [`upstream.sh`](upstream.sh) pins, those of
19 to 23 December 2026. The registrar-backed contract and its evidence keep
the older ones.

The deployed WASM is immutable and pinned by archived evidence, so the design
targets a new contract version. Nothing here changes the existing contract,
its module or its evidence.

There are two such versions. The SPV-checked vault in
[`contract-spv`](contract-spv/src/lib.rs) came first and is a legacy version
now. The work goes on with the
[vault on a light client](contract-light-client/README.md), which takes its
place. The first one stays because the second one rests on its verifier and on
what this note found out with it.

From 2026-12-21 the SPV-checked vault takes no new features. A change to its
contract fixes a finding of a review or of a run on a public network, so that
the design can be reviewed as it stands and the work can move to such a run. Two
changes followed on 23 December. An old proposal or claim waits again, because
its delay can run out while nobody can answer. And a call takes more headers
than one send holds, because the 185 of one send leave no depth and delay that
price a capture of the checkpoint by a large pool high enough, and because the
public chain outgrew them within a day's pause.

| Part | Path |
| --- | --- |
| Guide for reviewers | [`spv-review-guide.md`](spv-review-guide.md) |
| Running a vault, its relayer and a refund | [`spv-operating.md`](spv-operating.md) |
| Allocation-free verifier | [`vault-spv`](vault-spv/src/lib.rs) |
| Verifier tests | [`vault-spv/tests`](vault-spv/tests) |
| Gas probe contract | [`vault-spv-probe`](vault-spv-probe/src/lib.rs) |
| Gas probe for hashing headers | [`hash-probe`](hash-probe/src/lib.rs) |
| Proving cost of headers outside a contract | [`header-proving`](header-proving/measure.sh) |
| Prototype of a Bitcoin light client for a domain's runtime | [`light-client`](light-client/README.md) |
| Prototype of a vault that holds that light client itself | [`contract-light-client`](contract-light-client/README.md) |
| What a relayer of that vault sends, and its random worlds | [`light_relayer.py`](../../vault_evidence/light_relayer.py), [`light_vault_world.py`](../../tests/light_vault_world.py) |
| That relayer, and the vault's devnet flow with its receipt | [`light-relayer-service.ts`](light-relayer-service.ts), [`light-devnet.ts`](light-devnet.ts), [`light-devnet-receipt.json`](light-devnet-receipt.json) |
| The same vault on the public Signet | [`signet.rs`](contract-light-client/src/signet.rs), [`light-signet.ts`](light-signet.ts), [`signet_light_vault.py`](../../tests/signet_light_vault.py) |
| A rehearsal of its deployment on mainnet's own blocks | [`light-mainnet.ts`](light-mainnet.ts), [`light-mainnet-receipt.json`](light-mainnet-receipt.json), [`header_node.py`](../../tests/header_node.py) |
| What an owner of a deposit in it sends, and the programs that do | [`light_owner.py`](../../vault_evidence/light_owner.py), [`light-deposit.ts`](light-deposit.ts), [`light-refund.ts`](light-refund.ts) |
| When a payout from it may go out, and the program that says so | [`light_release.py`](../../vault_evidence/light_release.py), [`light-release.ts`](light-release.ts) |
| A release key that several wallets share | [`light_wallet.py`](../../vault_evidence/light_wallet.py), [`regtest_light_wallet.py`](../../tests/regtest_light_wallet.py) |
| How it stands, for anybody outside | [`light_status.py`](../../vault_evidence/light_status.py), [`light-status.ts`](light-status.ts) |
| State tree of Zeno's next phase, for its measurement | [`state-tree`](state-tree/src/lib.rs) |
| Measurement script | [`vault-spv-probe/measure.sh`](vault-spv-probe/measure.sh) |
| SPV-checked vault | [`contract-spv`](contract-spv/src/lib.rs) |
| Vault build and test script | [`contract-spv/check.sh`](contract-spv/check.sh) |
| Standing relayer and its service | [`spv-relayer.ts`](spv-relayer.ts), [`spv-relayer-service.ts`](spv-relayer-service.ts) |
| The owner's deposit and refund | [`spv-deposit.ts`](spv-deposit.ts), [`spv-refund.ts`](spv-refund.ts) |
| Devnet flow and its receipt | [`spv-devnet.ts`](spv-devnet.ts), [`spv-devnet-receipt.json`](spv-devnet-receipt.json) |
| Every devnet run | [`spv-devnet-runs.md`](spv-devnet-runs.md) |
| Mainnet coinbase sample | [`coinbase-sample/sample.py`](coinbase-sample/sample.py), [`sample.json`](coinbase-sample/sample.json), [`ocean-sample.json`](coinbase-sample/ocean-sample.json) |

## What the registrar checks today

The registrar's host runs the [Phase A verifier](../phase-a-bitcoin-spv/src/main.rs)
before each call. The contract sees only the call's arguments.

| Call | Host check before the call | Bitcoin data in the arguments |
| --- | --- | --- |
| `admit_funding` | [`--vault-funding`](../phase-a-bitcoin-spv/src/vault_funding.rs): regtest headers from genesis with links, bits and proof of work; the funding block and one descendant; a partial Merkle tree for the funding txid; the 64-byte guard; the output's exact amount and Taproot script. A message signed by the CSV refund key binds the Zenon caller, asset, outpoint, block and payout. | Outpoint only |
| `record_bitcoin_refund` | [`--csv-refund`](../phase-a-bitcoin-spv/src/csv_refund.rs): the funding check again; the full refund block, its Merkle root and witness commitment; six descendants; the refund at least six blocks after the funding block; the exact signed bytes, the CSV leaf, its Taproot commitment and the Schnorr signature. | Refund txid and block |
| `update_bitcoin_refund_anchor` | [`--select-regtest-tip`](../phase-a-bitcoin-spv/src/regtest_chain.rs) on the primary and observer views. A zero block holds the anchor once another branch overtakes it. A block re-anchors the same signed refund after it reconfirms. | Block or zero |
| `approve_refund_delivery` | Both views reopened and the refund rechecked against them. | Refund txid, block and digests of both header views |

## Evidence for each call

In the SPV version, each Bitcoin-facing call carries one `evidence` argument:
a header count, the headers that extend the stored checkpoint, then a
proof. Any account may submit it. The contract checks the evidence before it
writes.

| Call | Header chain and work | Depth | Inclusion proof | Transaction rule | Stored |
| --- | --- | --- | --- | --- | --- |
| `admit_funding` | Headers from the checkpoint; the tip passes fork choice | Funding block plus one descendant, as Phase A; a mainnet release should use the reorganization depth | txid branch of the funding transaction, with the coinbase and its txid branch of equal depth | Output `vout` pays exactly `payout_sats` to `OP_1 <output key>`; a zero-value `OP_RETURN` output carries the admission commitment | Funding block and height, refund key, best tip |
| `record_bitcoin_refund` | Same | Refund block plus six descendants; the admitted funding block still at its height when above the checkpoint; refund height at least funding height plus the CSV delay | Coinbase txid branch, witness reserved value, the coinbase's BIP141 commitment and the refund's wtxid branch of equal depth | One input spending the admitted outpoint, empty `scriptSig`, `nSequence` equal to the CSV delay, version 2 or more, one output below the funded value; witness of a 64-byte signature, the exact CSV leaf and a `0xc0` control block | Refund txid, anchor block and height, the work of the presented chain |
| Hold (zero block) | A chain heavier than the one that recorded the anchor, which does not hold the anchor at its height | None | None | None | Zero anchor, new revision |
| Re-anchor | Same as recording | Refund block plus six descendants | txid branch of the recorded refund, with the coinbase's | The txid equals the recorded one | Anchor block, height and work |
| Replace (SPV-checked vault) | Same as recording | Refund block plus six descendants | Same as recording | The recording rules, with another txid; the anchor must be on hold | Refund txid, anchor block, height and work |
| `approve_refund_delivery` | Same | Refund block plus six descendants in the probe; a release sets the delivery depth | txid branch of the recorded refund, with the coinbase's | The txid equals the recorded one | Delivery input, block and a commitment to the claim, refund, block, tip and tip work |
| `advance_checkpoint` (new) | Same | The new checkpoint trails the tip by `D` blocks | None | None | Checkpoint record, best tip; a proposal in the SPV-checked vault |
| `finalize_checkpoint` (SPV-checked vault) | Headers from the checkpoint that hold the proposed block; a tip that passes fork choice becomes the best tip | The proposal is `CHECKPOINT_DELAY` Momentums old; one of `PROPOSAL_LIFE` or more waits for a second delay unless there are `MAX_HEADERS` headers | None | None | Checkpoint record and hashes, or the Momentum at which the second delay starts; the best tip when it passes fork choice |

The one `update_bitcoin_refund_anchor` call becomes two methods, because a
hold and a re-anchor need different evidence. Their revision rules stay as
they are. `register`, `authorize` and `claim_refund` read no Bitcoin data and
keep their current logic.

Three registrar inputs have no SPV counterpart:

- **Refund-key message.** The funding transaction carries the admission
  commitment instead. Only the funder can sign that transaction, and the
  commitment binds the depositor's L1 address, the chain ID and the
  contract ID, as the release does. A relayer can submit the admission but
  cannot redirect it, and no other deployment accepts the same funding. A
  contract test deploys the module twice from one account: the second
  deployment gets another ID and refuses the funding that the first admits.
  A funding therefore cannot move to another deployment either; moving a
  vault takes a new funding. Binding through a BIP340 signature by the
  refund key would need secp256k1 arithmetic in WASM. Its gas is not measured.
- **Full refund block.** The witness commitment path proves the signed refund
  bytes with two branches instead of the whole block.
- **Two header views.** Fork choice compares each presented chain with the
  best tip that any earlier call presented.

The contract does not verify the refund's Schnorr signature or the leaf's
Taproot commitment. Bitcoin consensus enforces both for a transaction in a
valid block, so a confirmed spend of the vault output whose witness reveals
the CSV leaf shows that the leaf is in the vault's tree. That inference is
the SPV assumption, listed below with the other trusted parts.

### Header chain

The contract stores the checkpoint as three leaves: hash, cumulative work,
and height, bits, time and period start time. Above the checkpoint a call
carries each header as a 44-byte compact record: its version, Merkle root,
time and nonce. The verifier extends the checkpoint header by header and
rebuilds each 80-byte header:

- with its parent's hash, which it derived for the header before, or the
  checkpoint's;
- with the bits of the network rule. On mainnet the bits change at every
  2016-block boundary from the parent's bits and the time since the first
  block of the ending period, within a factor of four and under the
  proof-of-work limit. Regtest keeps the minimum difficulty;
- the rebuilt header's hash must meet the target;
- the work of every header adds to the chain work.

A record that does not belong at its place rebuilds another header, whose hash
misses the target or is not the block that the record came from, so a record
carries nothing that a forger could not mine anyway. The verifier writes each
derived hash into a buffer that its caller passes, whose length bounds the
chain. A chain also holds fewer headers than a period of 2,016, so it crosses at
most one change of the difficulty. The SPV-checked vault keeps that buffer in
static memory, since the hashes of a long chain overflow the module's 32 KiB
stack. Final links below the checkpoint keep whole 80-byte headers: the verifier
applies no difficulty rule to them, and the lowest header's parent lies outside
the link.

The verifier does not check version floors, the rules of the testnets, or
each header's time against its own parent's median time past, only against the
checkpoint's. It bounds each header's time on both sides. `check_time` refuses a
header whose time is more than two hours after a clock that its caller passes,
as Bitcoin Core refuses a block that far ahead of its own clock, and one whose
time is not after a floor that its caller keeps. The SPV-checked vault passes
the Momentum's time and, as the floor, the checkpoint's median time past; the
probe checks no time. Without the clock, a forger who mines the last block of a
period can set its time freely and make the next target up to four times easier.
With it, that time can run at most two hours past the Momentum that presents it.
The next target then eases only by the time that the forger waits before
presenting its branch, about 7 percent a day, while the branch must stay above
the checkpoint and heavier than the best tip. The full factor of four would take
six weeks. Without the floor, an early time on the period's last block makes the
next target up to four times harder. Harder blocks carry more work per header,
and a call takes a fixed number of headers, so such a branch could outweigh the
public chain's part of a call with far fewer blocks. Bitcoin requires each
block's time to exceed the median time past of its parent, the median of the
parent's time and its ten ancestors', which never falls along a chain, so every
block above the checkpoint is later than the checkpoint's own median time past.
The vault keeps the times of the checkpoint's nine nearest ancestors, so each
finalization derives the new checkpoint's exact median time past from them and
the headers it presents, however few blocks it moves; a move of at least one
block never needs the tenth. The regtest genesis block's time stands for its
missing ancestors, which can only lower the median; a mainnet deployment pins
the real times of its checkpoint's ancestors and their median time past, and a
floor above the true median time past would refuse honest blocks for good.
`CheckpointPin::derive` takes them, with the checkpoint's hash, bits, time and
period start time, from the headers that reach back to the checkpoint's period
start and tenth ancestor, each linked to the one before, given the checkpoint's
height and cumulative work as a node reports them. A deployment's test can then
check its pins against the real headers, as the fixture's test checks the
genesis block's. [`checkpoint_pin.rs`](vault-spv/examples/checkpoint_pin.rs)
prints them as the constants that the deployment changes. A period that ends
above the checkpoint can then end early only by the time from the checkpoint's
median time past to its last block. In the fixture that is at most about 375
blocks of the period's 2,016, so at a steady block rate the next target becomes
at most about 23 percent harder. Where a call takes 1,700 headers, a checkpoint
that stands still for most of a period leaves the full factor of four. Such
blocks also cost their miner that much more, so the branch needs as much work as
before, only in fewer blocks. The first block's time counts only 2,016 blocks
later, and by then it lies below every checkpoint from which a call reaches that
far. The limit trusts the Momentum's time. A Momentum more than two hours behind
the Bitcoin network's clock refuses a block that Bitcoin nodes accepted until a
later Momentum catches up, and one ahead of it loosens the limit by as much. The
vault also asks each call's depth for the work of its confirmations at the
checkpoint's difficulty (`depth_at_checkpoint`). Blocks that a retarget above
the checkpoint made easier, whether by a forger's wait or because hashrate fell,
then confirm a call only with the work of as many blocks at the checkpoint's
target. After a real drop a call waits for more blocks until the checkpoint
passes the retarget: ten instead of seven for a refund after the 27.9 percent
drop of 3 July 2021. The regtest probe asks for no minimum work.

One call carries every header from the checkpoint to its chain's tip. Settlement
takes a payload of up to 8,192 bytes in one send, which holds at most 185
compact headers after the method selector and the length prefixes, and fewer
next to a proof. A longer one goes to it in chunks of 15 KiB: a start, the
chunks, and a finalize that becomes the domain's input and pays a price in ZNN
for each byte. Gas then bounds the chain and not the payload. A header costs
about 50,500 gas, and an input may use 100 million. `MAX_HEADERS` is the most
that the vault takes, 370 in the fixture, so that its tests reach the limit for
about 20 million gas. A mainnet deployment can take 1,700, about twelve days of
blocks, for about 89 million. Their records take 74,800 bytes and leave more
than 20 KB for a proof. The pinned SDK gives a contract room for 8,192 bytes of
input and a stack of 32 KiB. The executor writes the input over the start of the
module's memory, where the stack is, so one longer than the stack would
overwrite the constants behind it. The build therefore raises both, to 98,304
bytes and 128 KiB, with a
[patch](contract-spv/harness/zeno-contract-payload.patch).

Settlement takes no deposit with a call in chunks. An admission over that many
headers therefore uses a fee that its caller has paid before, with
`prepay_admission`. A call that proves a block below the checkpoint carries at
most 48 headers, whatever the depth, so a depositor who waits until the
checkpoint has passed its blocks needs no chunks.

`advance_checkpoint` moves the checkpoint to `D` blocks below a presented tip,
and anyone may call it. The SPV-checked vault only proposes that block, at most
48 blocks above the current checkpoint, and `finalize_checkpoint` moves the
checkpoint there `CHECKPOINT_DELAY` Momentums later. However late a relayer
comes, it presents the chain's first `MAX_HEADERS` blocks and moves the
checkpoint 48 blocks at a time.

The best tip stays within `MAX_HEADERS` of the checkpoint: every chain that set
it started at the checkpoint of its time, and the checkpoint only rises. A chain
as heavy as the best tip therefore always fits in one call, but a heavier one
may not: a block at the edge of what a call takes, `MAX_HEADERS` above the
checkpoint, is outweighed only by a longer chain. A miner who presents a block
there first, even one mined beside the public block, leaves the public chain no
heavier chain that a call takes: a tie, or a little less when a retarget falls
just below the edge and the branch stamps the period's last block just after the
floor on header times above. A finalization therefore need not pass fork choice.
Every call that records a best tip drops the proposals that its chain does not
hold, so every proposal that waits lies on the best chain, and a chain that
holds the highest one whose delay has passed finalizes it. A call then reaches
up to 48 blocks higher. A call that records a best tip at least `EDGE` blocks
above the checkpoint, `MAX_HEADERS` less a full move, while no proposal waits
also proposes the block that an advance over its chain would, so a proposal
waits whenever such a tip is recorded: such a tip leaves a heavier chain less
than a full move, and a branch of harder blocks could outweigh the public
chain's part of it with fewer blocks.

A tie at the edge cannot deliver a forged refund there either. A delivery over
`MAX_HEADERS` headers refuses with `DeliveryAtEdge`, so its chain ends below the
edge, and fork choice makes it present a chain as heavy as the best tip. A move
of the checkpoint makes room, whoever finalizes it, and the miner could deliver
from its branch in the batch that moves it, before any relayer presents what the
public chain has up to the new edge. A delivery from evidence above the
checkpoint therefore also waits `MOVE_DELAY` Momentums after each finalization,
about three minutes in the fixture: one relayer interval of at most two minutes
and a call. A relayer facing a tie wakes when the lowest proposal's delay ends,
finalizes it and presents its chain in the next round. One proposal at a time
leaves 12 Momentums between moves for deliveries. Proposals side by side lie at
least 8 blocks apart, so the moves that they allow hold a delivery back only
until the checkpoint passes the refund's block, after which the final delivery
applies, which does not wait. The wait protects only against a branch that ends
below the new edge. A branch that reaches the new edge ties the public chain
again and still fits no delivery, but a later proposal may then lie on it, which
is the capture under [Open items](#open-items).

### Fork choice and reorganizations

The contract stores the best tip any call has presented: its hash and work.
Every call's chain must carry at least that work, and equal work counts only
for the same tip, which is the Phase A selection rule. A heavier chain
becomes the best tip. A reorganized block is refused in three ways:

1. a chain lighter than the best tip is stale;
2. a proof for a block that the presented chain does not hold does not match
   the header at that height;
3. a hold needs a chain heavier than the one that recorded the anchor, and
   that chain must not hold the anchor.

A recent delivery must prove the refund in the claim's anchor, so after a
reorganization that moves the refund, a hold, a re-anchor and a new claim
come first. A final delivery proves it in whichever final block holds it.

### Inclusion

A txid branch folds sibling hashes up to the header's Merkle root. The
verifier refuses a transaction whose base or total size is 64 bytes, which an
inner node could pose as (CVE-2017-12842). It parses transactions in place and
requires the canonical encoding, at least one input and output, and no
trailing bytes. A branch is at most 20 levels deep.

A branch alone does not show how deep the tree is, and the 64-byte check
covers only one direction of that attack. A real 64-byte transaction in a
block, whose second half is the txid of a transaction that no block holds,
lets a branch one level deeper prove that transaction. Grinding the two
transactions to fit takes about 2^72 hashes and a pool that mines the
non-standard one, but no forged blocks, so no depth or delay would catch it.
Every proof therefore also proves the block's coinbase at position 0, with
the null prevout and through a branch as deep as the transaction's. A
coinbase's first 32 bytes are its version, one input and 27 zero bytes of
the null outpoint, so no transaction can sit below it, and the 64-byte check
keeps an inner node from posing as one. Its branch therefore has the tree's
depth, and so does the transaction's. Neither branch can sit at position 0.

A witness proof also takes the last coinbase output with the BIP141 prefix.
The wtxid branch, with the reserved value, must reproduce that commitment.

## What remains trusted

**Header source.** The contract checks every header it receives but cannot
see headers that nobody presents. A chain only has to carry more work than
the best tip the contract has seen. If relayers fall behind, an attacker who
mines the required confirmations on a private branch can present a funding
or refund that the public chain never confirmed. Fake evidence therefore
costs at least the work of the required confirmations. If the contract's
view is current, it costs more than the public chain's work since the fork.
Permissionless submission keeps the honest view current while one honest
relayer is live. A freshness bound against the Momentum time and a delay
before delivery would narrow the window. The SPV-checked vault waits
`DELIVERY_DELAY` Momentums between a claim and its delivery; neither it nor
the probe has a freshness bound. [Mainnet parameters](#mainnet-parameters)
prices these attacks.

**Checkpoint.** The release pins the first checkpoint: hash, height, bits,
time, period start time and cumulative work, and in the SPV-checked vault
the times of its nine nearest ancestors and its median time past. A header
carries neither its height nor the cumulative work, so those two need the
whole chain or a node's word, and a wrong height would move the period
start that the record keeps; the rest follows from the checkpoint's hash
and the headers below it. Everything the contract accepts extends it. A
checkpoint on a minority branch makes every later check wrong, and a
reorganization below the checkpoint cannot be followed. Advancing the
checkpoint is final, so the advancement depth `D` is part of the trust. The
SPV-checked vault finalizes an advance `CHECKPOINT_DELAY` Momentums after
its proposal, and a heavier chain without the proposed block cancels it, so
that delay is part of the trust too.
[Racing the delays](#racing-the-delays) prices both against a miner's share
of the hashrate.

**Reorganization depth.** Each call names its confirmation depth: the
funding depth, six refund descendants and the delivery depth. The checkpoint
depth `D` should be at least the largest of them. A reorganization deeper than
a call's depth but above the checkpoint is followed, so a refund can go on
hold and be re-anchored until delivery. Delivery emits an irreversible L1
withdrawal, so its depth is the final assumption.

**Consensus validity.** The contract assumes that the heaviest chain contains
only valid blocks. It does not run scripts or check signatures. A miner who
produces the required confirmations can include an invalid spend.

**Vault descriptor.** The contract checks the funding output key against the
admitted key but cannot derive that key from the descriptor without curve
arithmetic. The release verifier keeps the descriptor check, as it does today.

**Calls in time.** The vault's delays count Momentums. A delay protects the
vault only while relayers can see what it takes and get a call in before the
delay ends. Three things can prevent that:

- Settlement takes no inputs. The network's administrator, one address in
  go-zenon, can pause submissions. In the pinned
  [Settlement](https://github.com/digitalSloth/go-zenon/tree/1622f4339e3aa6729714234dab002cdc5d946d0c)
  that refuses every input, for up to seven days at a time. The administrator
  can also set the domain's status to paused, without a limit in time. That
  refuses deposits and payloads in chunks, but still takes a call without a
  deposit that fits one send. Momentums go on meanwhile, so the delay of a
  proposal or a claim that entered just before the pause can end without an
  answer. The vault therefore does not trust an old one. A finalization
  `PROPOSAL_LIFE` Momentums after the proposal, 60 in the fixture, starts a
  second delay instead of moving the checkpoint, and a claim that has waited for
  `CLAIM_LIFE`, 120, has to be made again. After a long pause relayers then have
  a whole delay to answer. Two cases remain. When a pause ends before those
  limits, the first call after it decides. And a long pause can take the public
  chain past the edge of what a call takes, where it only ties a private branch
  that got as far. In the fixture that takes about two days, with the
  [mainnet parameters](#mainnet-parameters) more than seven, the most that one
  submit pause lasts. A branch of 1,653 blocks, 323 in the fixture, could then
  take the checkpoint, as the [open items](#open-items) describe. A pool with 45
  percent of the hashrate needs about 25 days for that many, and one with 14
  percent about 80, for about 5,200 BTC of rewards. The branch ends once the
  checkpoint moves past the block where it forks, which relayers reach in the
  day that must pass between two submit pauses. A paused status can last longer.
  Relayers can still move a checkpoint whose calls fit one send then, as at the
  fixture's depth, but a deep checkpoint's calls go in chunks and have to wait
  until it ends. An owner's claim, and a delivery of a refund that the
  checkpoint has passed, still fit one send then.
- No executor settles batches. Inputs still land in order, and run later at the
  Momentum that confirmed them. A relayer that reads the vault from settled
  batches sees neither a proposal nor its finalization before the next batch.
  Another executor may step in, but only after a fallback delay of 60 Momentums
  to six hours, which the administrator sets. The
  [standing relayer](#standing-relayer) can read an executor that its operator
  runs instead. That one runs the same inputs without settling them, so the
  relayer sees a call a few Momentums after Settlement took it, and its answer
  counts from the Momentum in which it lands. That executor runs ahead of
  Settlement by as many batches as its `maxPendingBatches` allows, 8 by default
  and at most 64.
- A relayer's own call waits. The standing relayer waits up to ten minutes for a
  call to land before it looks again, which is longer than the fixture's
  checkpoint delay. Where the price of plasma follows demand, a crowd can also
  push it up. The relayer pays the price of the moment, and more while a call
  waits, as far as its fused QSR goes. In the pinned node a Momentum aims at
  1.05 million plasma, that of 500 fused QSR, and the price rises by up to a
  tenth with each one that takes more. So whoever wants to keep it at ten times
  the lowest price needs about 5,000 fused QSR, which are locked and not spent,
  and a relayer needs as many to get one block of 15 KiB through. Its fused QSR
  is part of what protects the vault.

[Racing the delays](#racing-the-delays) assumes that none of this happens. The
[open items](#open-items) list what would help.

**Settlement's administrator.** Besides pausing a domain, that address can
change the domain's runtime after a delay, so the vault trusts it as every
contract of the domain does. The gas and the payload that one input may have
belong to that runtime. If either fell below what the vault's calls need, the
checkpoint and the refunds would stop. The address also sets the price of a
payload in chunks, again after a delay and at most one ZNN a byte. And it can
set the most of an asset that one batch may withdraw, which it can later only
raise. The vault delivers a refund in one withdrawal. A delivery above that cap
fails and changes nothing, so it can be sent again once the cap is higher. An
owner should compare a deposit with the cap before registering it.

The rest of the Zeno side is unchanged: Settlement acceptance and the Momentum
checkpoints carry the same trust as in the current handoff.

### Mainnet parameters

These are the parameters for Bitcoin's mainnet on an attested domain. What a
[domain with validity proofs](#a-domain-with-validity-proofs) would change comes
later.

At height 979,560 mainnet's difficulty was 145.09 T. A block then carries
about 6.2 × 10²³ hashes of work and earned its miner about 3.14 BTC on
average over the 15 blocks up to that height, according to mempool.space.
Each forged block therefore costs a miner about one block reward that it
does not earn on the public chain.

The most damaging attack does not forge a refund; it moves the checkpoint.
The probe's `advance_checkpoint` stores the block `D` below the presented
tip at once, and headers that do not extend the stored checkpoint no longer
connect. A miner mines `D + 1` blocks on top of the best tip the contract
knows. If it presents them in an advance before any relayer presents more
work, the checkpoint lands on its private branch. From then on no relayer
can present the public chain. The contract follows only the attacker's
branch, and every admitted vault depends on it. With `D` = 7 this takes 8
blocks, about 25 BTC in forgone rewards.

Whether a miner can find those blocks first depends on how far the
contract's view lags the public chain. If relayers present every block, the
attacker must outpace the whole network, as in a majority attack. If the best
tip is refreshed only every `R` blocks, a miner with share `q` needs
`(D + 1) / q` block intervals on average to find its blocks. A pool with
`q ≥ (D + 1) / R` therefore finds them within one refresh interval on
average. A relayer that only advances in 64-block steps has `R` = 64, and
with `D` = 7 that is a 12.5 percent share. In the week up to height 979,560,
AntPool, Foundry USA and F2Pool each mined more than 16 percent of blocks.

The SPV-checked vault therefore advances in two steps. `advance_checkpoint`
only proposes the block, and `finalize_checkpoint` stores it
`CHECKPOINT_DELAY` Momentums later, 30 in the fixture, if it is still
proposed, it is the highest proposal whose delay has passed, and the
presented chain holds it. Until then, any relayer that presents a heavier
chain without the proposed block replaces the proposal, which restarts the
delay. A miner with a minority share finds its `D + 1` private blocks more
slowly than the rest of the network extends the public chain from the same
block, so the public chain is usually heavier by the time it proposes. To
finalize, the miner must keep its branch heavier than every chain that
relayers present during the delay, which takes a majority or a lucky run,
unless no relayer answers within the delay. [Racing the
delays](#racing-the-delays) prices how soon such a run comes. Relayers no
longer need to present every block: they watch the stored proposal and
present the public chain when it does not hold the proposed block.

Each move of the checkpoint now takes two calls. On Core's chain a one-block
proposal costs 1,340,384 gas and its finalization 1,493,494; a 48-block move
over 54 headers costs 3,672,952 and 3,869,860. Moving the checkpoint 48
blocks every eight hours therefore takes about 23 million gas a day. An
answer to a proposal costs about as much as a proposal. Refreshing every
block, which the probe would need against a 12.5 percent pool, would cost
about 200 million gas a day at the price of a one-block proposal.

A forged refund costs one block less, the refund block and six descendants,
about 22 BTC, but affects one vault. The depositor controls when it
records, claims and approves. The vault therefore waits 60 Momentums, about
ten minutes, between a claim and its delivery. That gives relayers time to
present the heavier public chain, which makes the forged chain stale for
the approval. The forged chain must pass fork choice, so its record makes
its private tip the vault's best tip, which no honest node's chain holds.
The standing relayer presents its chain as soon as that chain is heavier
than such a tip. A relayer that waited for its next move of the checkpoint
would leave the miner to outweigh only a best tip hours old, not the public
chain. So would one that presented its chain once and then waited: the
claim outlives the overtaken branch, which needs only to outweigh the tip
that the relayer last presented. A delivery from evidence above the
checkpoint therefore also waits 60 Momentums after the best tip last moved
to a chain without the one before, and refuses with `ChainJustReorganized`
until then or when its own chain would move it so. The delivery must also
prove the refund in the claim's anchor, so a branch mined later on the tip
that the relayer presented cannot carry the same refund instead. The branch
that holds the claim's anchor, once a relayer overtook it, must then stay
heavier than every chain presented for a whole delay after it returns, as
after the claim, which is what [Racing the delays](#racing-the-delays)
prices. A branch that ties the public chain at the edge of a call fits a
delivery only after a move, and then waits the move delay, in which
relayers present the public chain, unless the branch also reaches the new
edge (see the open items). A miner that races that delay pays more than the
seven blocks, as [Racing the delays](#racing-the-delays) shows.

| Parameter | Fixture | What a mainnet value must cover |
| --- | ---: | --- |
| Checkpoint depth `D` | 7 | Forging `D + 1` blocks captures the probe, so `D` prices that attack. In the SPV-checked vault a deeper `D` makes a racing miner build a longer branch: with a one-hour delay a 45 percent pool needs about 14 days or 1,200 BTC at depth 144 and about 6.9 years or 140,000 BTC at depth 576. Recent evidence carries at least `D` headers, for about 50,700 gas and 44 bytes each. |
| Checkpoint delay | 30 Momentums | Longer than the domain's fallback delay and the relayers' reaction, since an executor that stops can leave relayers without a new state for that long (see [What remains trusted](#what-remains-trusted)). Short enough for the checkpoint to keep pace, since it moves at most 48 blocks per delay: with one hour it catches up in a day after a pause of a week, with six hours in three weeks. At depth 7 the delay sets most of the price of a capture, at a deep checkpoint little of it. |
| Proposal life | 60 Momentums | The checkpoint delay and the time in which relayers surely finalize a proposal. A shorter one leaves less room for a pause that ends just after a delay, and a relayer that comes later loses only another delay. |
| Best-tip refresh | None | Relayers must present the public chain within the checkpoint delay of a proposal that it does not hold, and within the delivery delay once it is heavier than a best tip that it does not hold. The standing relayer does both. |
| Refund depth | 7 | About 3.14 BTC per block against the value of a vault. At 144 blocks with a day's delay a forged refund takes a 45 percent pool about 64 days or 3,400 BTC. |
| Funding depth | 2 | The reorganization depth, as Phase A notes. |
| CSV delay | 6 blocks | The time from the funding's block to the confirmed payout: the deposit, its authorization, the payout's release and a time of high fees. After it the depositor can take the bitcoin back even if the payout is on its way. The examples take 1,008 blocks, a week. |
| Delivery delay | 60 Momentums | At least one relayer refresh, so the public chain reaches the contract before delivery. A recent delivery also waits as long after each reorganization of the best tip, so a branch that a relayer overtook must hold the best tip for a whole delay again. It must also exceed the fallback delay, as the checkpoint delay must. A longer delay slows only refunds: at 24 hours a forged refund takes a 40 percent pool about 85 days or 10,000 BTC. |
| Claim life | 120 Momentums | The delivery delay and the time in which an owner surely delivers. A recent delivery also waits after each move of the checkpoint and each reorganization, so the time must leave room between moves. An owner who comes later claims again. |
| Most headers in a call | 370 | The depth, a full move, the blocks of a delay and the time for which the checkpoint may stand still, longer than the seven days of a submit pause. An input may use 100 million gas, enough for about 1,900 headers; 1,700 leave a tenth of it. |
| Move delay | 18 Momentums | One relayer interval and a call after each finalization, so the public chain outweighs a branch that tied it at the edge of a call before the wait ends. Shorter than the checkpoint delay, so one proposal at a time leaves deliveries room between moves; a refund that side-by-side proposals hold back takes the final delivery once the checkpoint passes it. |
| Header time limits | After the checkpoint's median time past and at most 2 hours after the Momentum's time | Bitcoin's own lower bound and Bitcoin Core's upper one. A forged time at the end of a period then eases the next target only by the time that the forger waits, about 7 percent a day, and hardens it by the blocks between the checkpoint and that end. A deployment pins its checkpoint's ancestors' times and their median time past, the first floor, which must not exceed the true one; `CheckpointPin::derive` takes them from the real headers. |
| Minimum work per call | The call's confirmations at the checkpoint's difficulty | A rule rather than a number, so blocks that a forger's wait made easier do not count. After a real drop a call needs more blocks until the checkpoint passes the retarget: after 3 July 2021, ten instead of seven for a refund and three instead of two for an admission. |

#### Racing the delays

The two-step advance and the delivery delay make a miner race the public chain.
[`race.py`](delay-race/race.py) prices that race for a miner with a share of the
hashrate that plays as well as it can. It keeps the blocks that it finds on a
private branch and shows them only to the vault. As soon as the branch holds
`D + 1` blocks and is at least as heavy as the public chain, it proposes a
checkpoint, and that is finalized if the branch stays so for the whole
checkpoint delay. The standing relayer answers only a strictly heavier chain, so
the miner wins ties. At any time the miner may give the branch up and start
again at the public tip, or go on with one that has fallen behind.

A block is lost if its branch wins, which the vault then follows but the public
chain orphans, or if the miner gives the branch up while it is not ahead. A
branch that is ahead can be published instead, which returns its rewards. Blocks
arrive every ten minutes on average, all with the same work, and relayers answer
as soon as the public chain is heavier. The script finds two strategies by
dynamic programming, the one that captures soonest on average and the one that
loses the fewest rewards, at 3.14 BTC a block. Each entry below has the time of
the first and the loss of the second. In this model no strategy does better.
[`test_delay_race.py`](../../tests/test_delay_race.py) checks the figures
against a simulation and against a second way to compute them, and requires the
committed [`report.txt`](delay-race/report.txt).

Until 23 December 2026 this section priced a miner that restarted whenever the
public chain got ahead and never published a branch. It called that a bound from
above, and still advised to keep the value of a checkpoint below it. The figures
now are up to eight times lower.

A pool with more than a third of the hashrate can also earn more than its share
by holding blocks back, as selfish mining does. The BTC figures do not count
that, so for such a pool the time says more.

The standing relayer reads the vault at least once per interval, at most two
minutes, even while it waits out a delay, and its answer then takes a call to
land, so a delay protects only for what is left of it after that. The
five-minute row depends little on its delay: with none, a 10 percent pool still
needs about 350 days or 16,000 BTC, because the `D + 1` private blocks set it. A
reaction of three minutes turns the hour's 8.3 years or 140,000 BTC for that
pool into 7.5 years or 120,000 BTC. An advance over a heavier chain succeeds
whether or not it proposes a block, and a changed best tip starts the relayer's
next round, so against a forged refund the relayer presents its chain at once,
even while its own proposal waits out its delay. A spent gas budget does not
withhold it. The ten-minute delivery row depends little on its delay either:
with none, a 10 percent pool still needs about 120 days or 5,300 BTC instead of
170 days or 7,500 BTC.

The time that relayers take has a second effect. A lead of the public chain that
ends before they have shown it does not end the miner's delay. Both effects
together let a miner through a delay more often than an instant answer would.
How much more depends on the relayers' time and not on the length of the delay:

| Response | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 minute | 1.09 times | 1.08 times | 1.07 times | 1.06 times | 1.06 times |
| 3 minutes | 1.30 times | 1.26 times | 1.22 times | 1.18 times | 1.17 times |
| 10 minutes | 2.34 times | 2.05 times | 1.82 times | 1.63 times | 1.55 times |

The price falls by less, since a miner that has fallen behind often draws level
again anyway and starts the delay anew. In a simulation with three minutes, for
the checkpoint at depth 7 with an hour's delay, a capture takes a pool with 10
percent about 12 percent less time than the table below gives, one with 20
percent 8 percent less, and one with 30 percent 5 percent less.

| Checkpoint delay | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: |
| 5 minutes (30 Momentums) | 1.1 years, 19,000 BTC | 5.2 days, 470 BTC | 17 hours, 96 BTC | 6 hours, 45 BTC | 4.3 hours, 36 BTC |
| 1 hour (360 Momentums) | 8.3 years, 140,000 BTC | 19 days, 1,700 BTC | 1.6 days, 210 BTC | 10 hours, 66 BTC | 6.7 hours, 49 BTC |
| 2 hours (720 Momentums) | 84 years, 1.4 million BTC | 77 days, 7,000 BTC | 3.5 days, 420 BTC | 16 hours, 90 BTC | 9.7 hours, 64 BTC |
| 4 hours (1,440 Momentums) | 11,000 years, over 21 million BTC | 3.3 years, 110,000 BTC | 15 days, 1,500 BTC | 1.3 days, 170 BTC | 16 hours, 100 BTC |
| 6 hours (2,160 Momentums) | over a million years, over 21 million BTC | 50 years, 1.6 million BTC | 56 days, 5,400 BTC | 2.4 days, 290 BTC | 1 day, 150 BTC |

The fixture's 30 Momentums let a 30 percent pool capture the checkpoint in about
17 hours or for about 96 BTC. A longer delay raises the price, but the
checkpoint moves at most 48 blocks per delay, which Bitcoin mines in eight hours
on average. With a delay of eight hours or more, the checkpoint falls ever
further behind the chain. Six hours leaves a quarter of its pace as slack. There
a 30 percent pool needs about 56 days or 5,400 BTC, and a 40 percent pool about
2.4 days or 290 BTC.

A deeper checkpoint makes the branch longer, and every recent proof as well.
Before a finalization such a proof can need every header from the checkpoint to
the tip: the depth, the full move and the blocks mined during the delay, 630 at
depth 576 with a one-hour delay, for about 34 million gas. The rest of the 1,700
headers that a mainnet deployment can take is the time for which the checkpoint
may stand still. The table gives that time, and the time that the checkpoint
then needs after a pause of seven days until it is as close to the tip as
before. The relaying gas counts one proposal and one finalization for every 48
blocks, on the line through the contract tests' calls over 8 and 54 headers:

| Checkpoint depth | Checkpoint delay | Standstill | Catching up | Relaying gas a day | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 6 hours | 11 days | 21 days | 29 million | over a million years, over 21 million BTC | 50 years, 1.6 million BTC | 56 days, 5,400 BTC | 2.4 days, 290 BTC | 1 day, 150 BTC |
| 144 | 1 hour | 10 days | 1 day | 66 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 2.5 years, 84,000 BTC | 14 days, 1,200 BTC |
| 144 | 6 hours | 10 days | 21 days | 71 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 7.2 years, 220,000 BTC | 22 days, 1,500 BTC |
| 288 | 1 hour | 9.4 days | 1 day | 110 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 1,300 years, over 21 million BTC | 95 days, 6,600 BTC |
| 288 | 6 hours | 9.2 days | 21 days | 110 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 3,700 years, over 21 million BTC | 150 days, 8,900 BTC |
| 432 | 1 hour | 8.4 days | 1 day | 150 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 560,000 years, over 21 million BTC | 1.4 years, 31,000 BTC |
| 432 | 6 hours | 8.2 days | 21 days | 160 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 2.2 years, 44,000 BTC |
| 576 | 1 hour | 7.4 days | 1 day | 200 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 6.9 years, 140,000 BTC |
| 576 | 6 hours | 7.2 days | 21 days | 200 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 11 years, 210,000 BTC |

At depth 7 the delay sets most of the price. At a deep checkpoint the `D + 1`
private blocks do: with no delay at all, a capture at depth 576 still takes a 45
percent pool about 5.7 years or 120,000 BTC. A delay of one or two hours
therefore serves a mainnet deployment better than six: it lowers the price by
about a third, and after a pause of a week the checkpoint is back in step within
one to three days instead of three weeks. The delay must still outlast the
domain's fallback delay and the relayers' reaction. The
[standing relayer](#standing-relayer) followed mainnet's own blocks at depth 576
with a one-hour delay, for the gas and with the recovery that the table gives.

Until 23 December 2026 a call held at most 185 headers, those of one send. No
depth and delay within that bound priced a capture by a 45 percent pool above
about 1,600 BTC, and at the deepest of them a stall of a few hours took the
public chain past the edge.

The pace does not depend on who proposes. A caller may propose a one-block move
after every finalization, for the gas of one short advance per delay, but the
relayer's own block then waits beside that proposal for only its own delay, and
no later proposal on that chain removes it, so the checkpoint keeps the
relayer's pace. Only once seven proposals wait does a block short of the full
move wait for the next finalization, and the full move joins them at any number.
If a short proposal blocked every longer one on its chain instead, the caller
could hold the checkpoint to one block per delay. If a higher proposal replaced
a lower one, the caller could propose one block above the relayer's just before
its delay ended and so put off every move by up to a delay.

A forged refund needs the private blocks that the refund's depth asks for and
the delivery delay, which does not limit how fast the checkpoint moves. The
model counts only branches that stay at least as heavy as the public chain for
the whole delay. The vault requires that of every recent delivery: once a
relayer presents the heavier public chain, the branch must hold the best tip for
a whole delay again before it delivers.

| Refund depth | Delivery delay | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 10 minutes (60 Momentums) | 170 days, 7,500 BTC | 3.5 days, 310 BTC | 14 hours, 79 BTC | 5.4 hours, 40 BTC | 3.9 hours, 33 BTC |
| 7 | 1 hour (360 Momentums) | 2.8 years, 47,000 BTC | 11 days, 1,000 BTC | 1.2 days, 160 BTC | 8.8 hours, 58 BTC | 6 hours, 44 BTC |
| 7 | 6 hours (2,160 Momentums) | 640,000 years, over 21 million BTC | 33 years, 1.1 million BTC | 47 days, 4,500 BTC | 2.2 days, 280 BTC | 23 hours, 150 BTC |
| 7 | 24 hours (8,640 Momentums) | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 5,200 years, over 21 million BTC | 85 days, 10,000 BTC | 6.8 days, 1,100 BTC |
| 72 | 24 hours (8,640 Momentums) | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 4.7 years, 110,000 BTC | 22 days, 1,600 BTC |
| 144 | 24 hours (8,640 Momentums) | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 110 years, 3 million BTC | 64 days, 3,400 BTC |

A long delivery delay prices a single forged refund higher, but a captured
checkpoint lets its miner forge every refund without a race. The checkpoint's
price therefore bounds what all the vaults that rely on it may hold. At depth
576 with a one-hour delay, relayed for about 200 million gas a day, that is
about 140,000 BTC against a 45 percent pool, and at depth 144 about 1,200 BTC. A
mainnet deployment must keep the value that depends on one checkpoint below the
price for the largest share that it guards against, or add a defense that does
not rest on the delays and the depth. No depth prices a miner with more than
half of the hashrate.

A branch that reaches the edge of a call first need not hold the delay any more,
since the public chain cannot outweigh it there. At the mainnet parameters the
edge lies seven days or more above the public chain's tip, so this helps a miner
only after a stall as long ([What remains trusted](#what-remains-trusted)).

## In-contract verification or a proof-carrying path

| | In-contract verification (prototype) | Proof-carrying path |
| --- | --- | --- |
| Where the check runs | In the vault call, in WASM | In a prover such as Ziren or SP1, outside the call |
| Contract inputs | Compact headers and branches: 0.75 to 2.2 KB per call in the fixtures, about 28 KB in chunks at a checkpoint depth of 576 | A proof and its public statement |
| Who verifies | The contract | Not the contract: the module has three imports and no pairing function. Pure-WASM Groth16 verification was not measured. An experimental devnet Settlement method already verifies Groth16 proofs, so verification would sit at that boundary. |
| Protocol change | None; it fits the current ABI | A way for the vault to read a statement verified at Settlement |
| Per-call cost | 0.9 to 7.2 million gas measured for evidence-carrying calls in the fixtures, 20 million for a checkpoint call over 370 headers and about 34 million at a depth of 576, of the 100 million that an input may use | Constant at the verifier; proving time is extra. The recorded batch proofs needed over an hour on hosted CPUs |
| Checkpoint | Needed, because an input's gas allows about 1,900 headers | A proof can start at genesis and drop the checkpoint trust |
| Extra checks | Gas grows with each check | Signatures, Taproot commitments and MuSig2 key aggregation fit in the proof |
| Fork choice and freshness | Contract state | Still needed: a proof shows that a chain exists, not that it is the best one |
| Zeno validity proofs | Proof A replays the contract, so it covers these checks, but a domain with such proofs [leaves too little gas](#a-domain-with-validity-proofs) for them | A separate statement |

The in-contract path was the smaller step, and the SPV-checked vault takes it.
It removes the registrar's attestation without a protocol change. A
proof-carrying path suits checkpoint advancement, where one proof could replace
a long header range, and the release side, which already uses Proof B. Neither
path removes the header-source and fork-choice trust.

### A domain with validity proofs

The vault needs today's kind of domain. In Zeno's
[release 0.1.1](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/phase-2/STATUS.md),
which runs the devnet here, the domain's executors attest each batch, and an
input may use 100 million gas. The
[specification of the next phase](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/phase-2/SPEC.md#19-constants),
as of 23 December 2026, allows such domains on test networks only. On mainnet a
batch has to carry a validity proof, so gas then stands for the work of proving
a call. An input gets 2 million by default, under a
[gas table](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/phase-2/SPEC.md#c4-gas-opcode-table-host-function-gas-effect-charge-out-of-gas-ordered-post-execution-validation)
of its own whose values are not final.

The vault's calls do not fit that:

| | Gas today, measured | With the starting values of the new table |
| --- | ---: | ---: |
| Loading the vault's module, in every call | 451,326 | about 944,000 |
| Each header of a call | 50,500 | about the same |
| A checkpoint call over 624 headers, for a depth of 576 | about 32 million | about 33 million |
| The limit of an input | 100 million | 2 million |

So about a dozen headers fit beside the storage that a checkpoint call reads and
writes. That is enough for the fixture's depth of 7 blocks and for no depth that
[the race](#racing-the-delays) prices. A higher limit for the vault's domain
would not help much. By
[Zeno's measurements](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/research/proving/R2-wasm-proving-cost.md)
one call over 624 headers would take almost two hours to prove on eight CPUs,
and a relayer has to answer within the checkpoint delay.

What does not fit is to check the whole depth in every call. A vault that
[holds a light client](#a-vault-that-holds-a-light-client) checks each header
once, and all of its calls fit. Three other changes would cost less, and none of
them is the vault's to make:

- Hashing outside the interpreter. Nine tenths of a header's gas go into
  [hashing it](#measured-cost), which the contract does in WASM. A prover with a
  circuit for SHA-256 needs about
  [3,300 units of proving work](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/research/proving/R3-smt-hash.md)
  for that instead of about 220,000. As a function of the host, priced by the
  new table's own rule, it would cost some 550 gas, and about a hundred headers
  would fit a call. That serves a depth of some fifty blocks, and not one of
  hundreds. The specification gives contracts no such function, and forbids one
  for SHA3-256.
- A Bitcoin light client in the domain's runtime. The specification reserves a
  [profile](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/phase-2/SPEC.md#64-foreign-fact-profile-ladder-secures-external-chain-truth)
  in which the proven state transition checks the headers of a foreign chain
  itself, and the
  [outline](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/phase-2/OUTLINE.md)
  names one for Bitcoin. [`header-proving`](header-proving/measure.sh) runs the
  vault's own verifier that way, over mainnet's blocks and in the SP1 release
  that Zeno measured with. Each header takes 2,500 cycles there and about 3,770
  units of proving work, a sixtieth of what it takes in the contract. The 624
  headers of a deep checkpoint take 2.4 million units, where one input may cost
  about 12 million. SP1 proved them in 259 seconds on a machine with four CPUs,
  and the proof verified. The wrapping that Settlement needs comes on top, by
  [Zeno's measurements](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/research/proving/R2-wasm-proving-cost.md)
  some twelve minutes on eight. A proof that a full block holds a transaction
  takes about 99,000 units, and 109,000 with its witness, against some 6.5
  million in the contract. The vault would then ask which blocks are confirmed,
  and keep only its deposits, claims and delays.
  [Measurement at `e589825`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51528545178/job/159249072779)
  ·
  [Proof at `f874907`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51531981670/job/159260237913)
  ·
  [Transaction proofs at `cd387c8`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51538132698/job/159280258825)
- A proof of the headers beside the call, as in the table above, that Settlement
  or the runtime checks for the contract.

The light client in the runtime is the way with the most room, and what this
note works out goes with it. [`light-client`](light-client/README.md) is a
prototype on the vault's verifier. Its page lists the rules that have to hold,
with their code and tests. It is no part of Zeno, and no domain runs it.

Anyone relays headers to it, and it checks each one once. It keeps every known
block above its root, on whichever branch, so a heavier branch may arrive in
pieces and no single input has to carry the whole depth. The best chain is the
one with the most work, and the first of equals. It takes the place of the
vault's checkpoint, best tip and proposals, for every contract of the domain at
once.

More confirmations alone would not be enough, for the reason that the
[vault's checkpoint moves in two steps](#mainnet-parameters): the client sees
only what somebody relays, so a private branch leads until somebody relays the
public one. A caller therefore asks for how long a block has been so deep, at
the root's difficulty, and waits out a delay in which others can answer. The
root moves by the same rule. Time counts only as far as others could answer in
it: after a pause of Settlement, however long, the client's clock has moved by a
small fixed part of the delay. Several pauses in a row, with less time between
them than a relayer needs, each give away that part, so it has to be small
against the delay. While Settlement runs, one input of any kind within that part
of the delay keeps the clock at full speed.

A fall of the difficulty slows the root, as it slows the vault's calls. On
mainnet's blocks around 3 July 2021, when it fell by 27.9 percent, a depth of
576 blocks took up to 800 until the root had passed the change.

A vault beside such a client asks much less of Bitcoin. The contract has sixteen
calls for the checkpoint, the deposits and the refunds, where an
[example](light-client/tests/vault.rs) on the client has two: one admits a
deposit, and one delivers a refund. The checkpoint, the proposals, and the
claims, holds and anchors of a refund go away, since the client itself waits out
the time in which somebody could show a heavier chain. If a branch confirms the
refund in another block, or another refund with a higher fee, the call only
needs the proof from there. The example takes its Bitcoin transactions from the
verifier's tests and is no contract: a domain would have to offer the client's
answers to its contracts first. The next section has a contract that holds the
client itself.

The dearest part of this is the client's state. The proven program knows only
the state's root, so an input brings a proof of every value that the client
reads, and one that it writes takes the way to the root again. Each such way
takes about 50,000 units, as much as thirteen headers. The client therefore
keeps together what it needs together: all blocks of a height lie in one value,
and the head holds the whole tip. An ordinary block then touches five values at
any depth and writes three: the head, the new block's height, the new root's,
and those of the two blocks that made one deep enough. A fall of the difficulty
adds a few until the root has passed it. The client then works out from the
missing work which block made another deep enough, instead of searching for it.
Below the root only the hash of every eighth block stays. A proof from another
one carries the headers up to it.

The most that an input may cost also bounds what the client may do at once. When
a longer branch takes the lead, its last piece must not have to rewrite every
height above the fork, and a root that lagged behind must not pass every block
that has become deep enough. The first versions of the prototype did both. With
a few hundred blocks that costs more than an input may, so the public chain
could not have taken the lead back from a private branch of that length. Now
blocks belong to lines without a fork, the head names the lines that the best
chain goes through, and the root passes a few blocks in each input. Forty-eight
blocks that let a branch of 624 lead take 5.3 million units, and eight steps of
the root 1.5 million.

- In SP1 an ordinary block, relayed by itself, takes 312,000 cycles and 466,000
  units with a depth of 576, in a state of 100,000 other values. Its input
  carries about 3.8 kB, most of it proofs. One input with 48 blocks takes 4.8
  million units, where 12 million are the limit. At that rate a relayer that
  starts four days behind needs five inputs.
  [Measurement at `0ba6a2a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51662223246/job/159694007283)
- A refund with its witness, in a block of 4,001 transactions, takes 406,000
  units for a call that asks for it, the proofs of the three values included. At
  six units for one unit of gas, the specification's rule, that is about 68,000
  gas. The same run measured it.
- [`state-tree`](state-tree/src/lib.rs) opens and updates the state from those
  proofs, in the
  [format](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/artifacts/smt-v2-proof-format.md)
  that Zeno has specified for its next phase. It agrees with the published
  vectors, and with the format's definition over random states and writes.
- The tests compare the client with a plain model in random worlds of some 250
  blocks each, with branches, pauses, late relayers and headers with bad work,
  times or versions.
- Random [races](light-client/tests/race.rs) test the rule itself. A miner shows
  a branch of their own to the client only, Settlement pauses, and one honest
  relayer needs its time to answer. The client took the branch for settled only
  where the public chain had not led for as long as the relayer needs, for the
  whole delay less that time and less what the pauses gave away.
- Bitcoin Core judges the client as well. In CI a
  [script](../../tests/regtest_light_client_core.py) gives a node a random tree
  of 2,000 regtest blocks and writes down its answers. The
  [client](light-client/tests/core.rs) has to take and refuse the same headers,
  follow the same best chain after each of them and count the same
  confirmations. On [mainnet's own forks](light-client/tests/mainnet-forks.txt),
  25 between December 2025 and November 2026, it takes the side that mainnet
  took, whichever branch arrives first.
- Earlier measurements show what the state costs. With
  [the state in the program's memory](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51544336287/job/159300662524),
  without any proof, an ordinary block took 56,000 units. With
  [a value for every block and another for its height](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51549044067/job/159316257970)
  it touched eight values and took 720,000 units, and 48 blocks in one input
  took 8.9 million.

#### A vault that holds a light client

[`contract-light-client`](contract-light-client/README.md) is a vault with that
light client in its own storage. It needs no change of the runtime. A call
carries a few headers and never the depth, so every call fits the 2 million gas
of an input on mainnet, at the starting values of the new gas table. Seven calls
take the place of sixteen:

- Anyone relays headers with `relay`, and keeps the client's clock running with
  `tick` while no block comes.
- Anyone makes room for blocks to come with `fill`.
- The owner hands the deposit over with `register`, which takes the proof of the
  funding output with it. The funding commits to the same terms as before, but
  the deposit and the bitcoin are two amounts.
- `authorize` issues the one authorization.
- `refund` takes the proof of the depositor's refund and pays the deposit back.
  A record, a claim, holds, anchors and a delivery are gone, since the client
  itself waits out the time in which somebody could show a heavier chain.
- `coinbase` takes the coinbase of the refund's block in pieces, where it does
  not fit the refund's proof.

[`check.sh`](contract-light-client/check.sh) runs its tests twice. The first
time it takes the pinned executor. The second time it takes a copy with the
[starting values](contract-light-client/harness/next_gas_table.py) of the new
table, and gives no call more than 2 million gas. The refund and the funding lie
in blocks of 4,001 transactions, unless the table says otherwise. A
[sample](coinbase-sample/sample.json) of mainnet's blocks has no longer proof
than the refund in a block with 14 levels.

| Call | Gas today | With the starting values of the new table |
| --- | ---: | ---: |
| `relay` with a block, and a step of the root | 670,938 | 1,039,048 |
| `relay` with four blocks, and four steps of the root | 1,069,731 | 1,533,845 |
| `tick` | 462,989 | 821,161 |
| `fill` | 588,125 | 989,169 |
| `register` | 1,165,805 | 1,570,703 |
| `register` in a block with 14 levels and a coinbase of 2,816 bytes | 1,512,433 | 1,922,035 |
| `authorize` | 460,460 | 814,756 |
| `refund` | 1,171,450 | 1,577,076 |
| `refund` from a block that the root has passed, with seven headers | 1,236,542 | 1,621,636 |
| `refund` in a block with 14 levels and a coinbase of 1.9 KB | 1,436,654 | 1,850,924 |
| `coinbase` with a piece of 7,936 bytes | 1,280,961 | 1,657,763 |
| `refund` under a coinbase of 990,000 bytes that came in 125 pieces | 1,222,334 | 1,628,418 |

One of the tests lets a module with mainnet's rules follow 22,300 of mainnet's
blocks from height 689,300 on, some 145 days with eleven changes of the
difficulty, among them the fall by 27.9 percent. The root waits for a depth of
576 blocks and for six hours. The relayer sends an input for every four blocks
and at least one an hour. With the new table the dearest of them takes 1,905,319
gas, and all of them together 61 million a day. A relayer that starts four days
behind needs 53 inputs. With today's table it is 42 million a day, where the
checkpoint of `contract-spv` takes about 200 million at that depth.

On 25 December 2026 the same test, with the module of that day, followed the
22,300 blocks from height 959,144 up to that day's tip, with
[`light_root.py`](../../vault_evidence/light_root.py) pinning the first of them
as the root. The dearest input took 1,827,868 gas with the new table, and a day
58 million.
([Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51713924342/job/159864333092))

With mainnet's rules a deposit and its refund wait for 144 blocks and six hours.
The depositor can take the bitcoin back alone 1,008 blocks after its funding, a
week, of which the deposit takes about 180. Until 25 December 2026 these rules
had the fixture's six blocks, so the bitcoin could go back before the vault even
took the deposit. Now the module does not build unless the payout has at least
as long as the deposit takes.
The model of [Racing the delays](#racing-the-delays) prices what a miner
captures with a private branch:

| Capture | Blocks | Delay | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A forged refund | 144 | 6 hours | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 6.9 years, 210,000 BTC | 22 days, 1,500 BTC |
| The client's root | 576 | 6 hours | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 11 years, 210,000 BTC |

One branch can carry a forged refund of every deposit whose owner takes part, so
its price bounds what all of them may hold together, and not each. Against 45
percent of the hashrate that is 1,500 BTC, and against 40 percent 210,000 BTC. A
longer delay or a deeper refund raises it, for the time that an honest owner
then waits. The figures assume a relayer that shows the public chain at once.
One that takes three minutes lowers them by a few percent at most.

The storage quota needed a remedy of its own. A contract holds only as many
bytes as somebody has bought for it, and a call that needs more fails as a
whole. Until December 2026 anyone could use this vault's quota up with small
deposits that come back. From then on every call with a public block failed,
while a miner could buy just the bytes that the calls with a private branch
needed. The prices above would not have held. Now the contract keeps room in
leaves of zeros, 208 bytes for each block to come. A block's leaves come out of
that room and go back into it, so the call as a whole needs no quota. The vault
takes a deposit only while it has room for 1,500 blocks, and takes a fee with it
that has to cover what the deposit's storage costs. A
[test](contract-light-client/src/tests.rs) uses the quota up and then lets the
public chain take the lead back from a private branch, and the deposit goes back
to its owner. In a third of the random worlds below the quota is used up too.

Four things made it fit:

- The client's state. An ordinary block touches five values, and no input works
  for a whole branch.
- Hashing and dividing. The `sha2` crate takes about 15,300 gas of the new table
  for each block of 64 bytes, at the settings that the SDK fixes, and the
  verifier's plain division a step for each of 256 bits. With its feature `lean`
  the verifier has code of its own for both, and a block takes 5,300.
  `contract-spv` keeps the crate, so its module stays the recorded one.
- Copying. The compiler's own functions for it take 3 KB of the module, which
  every call pays for, and are made for long stretches. The contract has
  [small ones](contract-light-client/src/memory.rs) instead, which save some
  seven percent of the dearest input.
- Values longer than 32 bytes. The runtime takes up to 16 KiB in one, and the
  SDK stores no more than 32 bytes. A
  [patch](contract-light-client/harness/zeno-contract-values.patch) adds
  functions for longer ones, since each value costs a proof of its own.

What speaks for the runtime all the same:

- Proving costs more. By the rule of the new table a unit of gas stands for up
  to six units of proving work, so a block takes up to 2.3 million units here,
  where the runtime's client takes 466,000. On Zeno's
  [reference machine](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/research/proving/R2-wasm-proving-cost.md)
  the core proofs of a day would take over three hours instead of forty minutes.
- Three quarters of a `tick` go into loading the module, which has 54 KB. Every
  call pays for that, whatever it does.
- A contract cannot ask another one within a call, so every contract that needs
  Bitcoin holds a client of its own and has to be relayed to.
- Its storage grows by the hash of every eighth final block, some 630 KB of
  quota a year. `contract-spv` keeps one for 48 blocks. The gas of the headers
  in between bounds how few a contract can keep.
- A long coinbase takes calls of its own. A refund's proof carries the coinbase
  of its block, and beyond some 4 KB it does not fit 2 million gas beside the
  rest. The depositor then sends the coinbase with `coinbase` first, in pieces
  of up to 7,936 bytes, and the vault keeps SHA-256's state between two of them.
  A coinbase as long as a block allows takes 125 calls of 1.66 million gas each,
  so a miner can no longer lock a deposit in custody. A deposit has no such way,
  since it comes with the proof of its funding. Beside a coinbase of more than
  2,816 bytes the owner's program registers none, and the depositor takes the
  bitcoin back with the CSV refund. The largest
  [coinbase measured](#open-items) has 2,379 bytes. `contract-spv` takes up to
  65,535 bytes in a call in chunks.

[`light_relayer.py`](../../vault_evidence/light_relayer.py) decides what a
relayer sends. It hands the node's chain over, answers a branch that the node
does not follow as soon as the node's chain has more work, and keeps the clock
running. A [test](../../tests/light_vault_world.py) runs it and the relayer's
own [loop](light-relayer.ts) against the contract in random worlds with a miner
who forges a refund, pauses of Settlement of up to five hours, a node that lags,
calls by strangers and a proven state that lies up to 40 Momentums behind. The
relayer is killed and started again now and then, and in some worlds a second
one helps, which is down at times. The contract never followed a lighter chain
than the node's for longer than the relayer needs. The forger was paid only
where, during the contract's whole delay, the public chain never led for longer
than the relayer needs to answer, counted from the end of the last pause. It
also reads from the vault's storage how deep a block lies, and for how long, as
the contract does: in every refund that the worlds ask for, the contract pays
exactly when that reading says so.
[`light_owner.py`](../../vault_evidence/light_owner.py) decides with it when an
owner's deposit and refund go out, and two
[programs](contract-light-client/README.md#a-deposit-and-its-refund) send them.
[`light_release.py`](../../vault_evidence/light_release.py) tells the holder of
the cooperative key when the [payout](contract-light-client/README.md#a-payout)
may go out: once Settlement has finalized the depositor's authorization, and
only while no refund can come first.

Under the new table the runtime charges for the contract's quota leaf after the
call, and the input's gas has to cover that as well. Where many branches have
blocks at the same heights, one block and the root's steps can need more than an
input has together. In the contract's random worlds a single block did, and fit
once a tick had moved the root. So after a piece that needs too much gas the
relayer sends half as many blocks, and ticks right before a single one, one at
first and then twice as many.

The gas is what the new table's starting values give. They are not final, no
release has them, and nobody has proved such a call. The contract has
[run on the devnet](spv-devnet-runs.md#the-vault-on-a-light-client) with its
relayer and its depositor's programs, through a heavier branch that confirmed
the refund again. It is a prototype that nobody has audited.

## Measured cost

[`measure.sh`](vault-spv-probe/measure.sh) builds the probe with the SDK and
executor that [`upstream.sh`](upstream.sh) pins, and Rust 1.99.1 as the SDK
requires. The probe makes each replaced call's storage writes on top of the
verifier. Its evidence comes from [`fixture.txt`](vault-spv-probe/fixture.txt).
A regtest chain with 4,001 transactions in the funding and refund blocks gives
12-level branches, as in a full mainnet block. The verifier test
[`probe_fixture.rs`](vault-spv/tests/probe_fixture.rs) regenerates the file and
requires the committed copy. The executor lets a contract pay out only what it
has claimed. The probe claims nothing, so its delivery stops at the withdrawal,
after all of its checks and writes.

| Call | Evidence | Headers | Gas |
| --- | ---: | ---: | ---: |
| `admit_funding` | 1,302 B | 5 | 2,784,330 |
| `record_bitcoin_refund` | 1,871 B | 16 | 3,491,273 |
| Hold | 750 B | 17 | 1,842,027 |
| Re-anchor | 1,744 B | 17 | 3,138,556 |
| `claim_refund`, no evidence | 0 B | 0 | 597,600 |
| `approve_refund_delivery`, up to the withdrawal | 1,744 B | 17 | 3,293,487 |
| `advance_checkpoint` | 750 B | 17 | 1,527,644 |

| `advance_checkpoint` headers | 8 | 16 | 32 | 64 | 100 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Gas | 1,093,816 | 1,497,648 | 2,305,312 | 3,920,640 | 5,737,884 |

Each header adds 50,479 gas in the probe and 50,500 in the SPV-checked vault.
Hashing it takes 44,949 of them, as [`hash-probe`](hash-probe/src/lib.rs)
measures, and the checks the rest. A txid proof in a 12-level block costs about
1.30 million gas, the difference between a re-anchor and a hold over the same 17
headers: the transaction, the coinbase and their two 12-level branches. A
witness proof has the same parts and the reserved value. Storage follows the
executor's gas table: 16,000 gas the first time a call touches a key, plus 500
gas and 20 gas per 32 bytes for each write.

The executor also charges every call 150 gas per 32 bytes of the instrumented
module before it runs. A call that only returns the chain ID costs 339,063 gas
on the 48,258-byte probe. The registrar-backed contract is 22,752 bytes, and its
`admit_funding` costs 184,492 gas when it stops at the registrar check.

The SDK compiles every contract for size, with `opt-level = "z"`, and so the
`sha2` crate that hashes in the vault. The probe hashes the same headers once
more with the compression function written out round by round, padding both
hashes itself. That takes 28,047 gas a header instead of 44,949, so a header
would cost the vault a third less, for about 8 KB more of module, or 40,000 gas
in every call. The contract keeps the crate while it takes no new features.

With mainnet's rules a call whose headers cross a change of the difficulty
costs about 200,000 gas more. [Mainnet's blocks](#standing-relayer)

Not measured: the gas of mainnet coinbases above the fixture's size (the open
items give their sizes), BIP340 verification in WASM, pure-WASM Groth16
verification, and the price of gas or storage quota.

## Tests

| Test | Checks |
| --- | --- |
| [`regtest.rs`](vault-spv/tests/regtest.rs) | Accepts the buried funding output and the CSV refund through the witness commitment. Refuses changed branches, indexes, coinbase branches and reserved values; short chains; low work, regtest headers under the mainnet profile and a missed target; compact records out of order or from a block of another difficulty, which hash to other blocks; a 64-byte transaction, an inner node posing as one and a funding one level below a 64-byte leaf; a proof without the block's coinbase at its depth; stale, equal-work and reorganized chains; a header more than two hours ahead of the caller's clock, or no later than the caller's floor, and the median time past at each height from the checkpoint's and its ancestors' times; the depth at the checkpoint's difficulty; changed funding terms and refund shapes; non-canonical encodings. Tells the blocks a chain holds from another branch's. Derives a checkpoint's pin from the headers back to the genesis block at every height, and one that ends at the largest height. Refuses a pin without its period's first block, an unlinked header, changed bits within a period, a missed target and, from the genesis block, other work than the headers'. |
| [`transactions.rs`](vault-spv/tests/transactions.rs) | Reads random transactions as rust-bitcoin 0.32.11 does, field by field, and takes or refuses the same ones after random changes of their bytes. Refuses every count and length in a longer form than it needs. Of a changed refund, it accepts exactly what the rule on the parts that rust-bitcoin reads accepts, for every other value of each byte and for random changes of its parts. Proves every transaction of blocks of 2 to 40, with its witness and without, and none once a byte of the proof has changed or it names another place, except where an odd tree repeats the same transaction. Refuses a proof through another commitment than the coinbase's last one, beside a first transaction that is no coinbase, and through a branch deeper than the coinbase's. |
| [`phase_a.rs`](vault-spv/tests/phase_a.rs) | Builds the Phase A binary from its own lock file and runs it on the same evidence. Both accept the funding and refund, both refuse the underconfirmed and reorganized cases, the 64-byte transaction and a wrong branch, and both pick the same tip. |
| [`chain.rs`](vault-spv/src/chain.rs) unit tests | The retarget matches rust-bitcoin 0.32.11 on 4,000 generated targets and timespans. |
| [`mainnet_retarget.rs`](vault-spv/tests/mainnet_retarget.rs) | Mainnet headers across the difficulty drop of 3 July 2021, from [`mainnet-retarget.txt`](vault-spv/tests/mainnet-retarget.txt). The verifier derives the eased bits from the ending period. Each record hashes to its mainnet block only with the bits that the verifier derives. At the checkpoint's difficulty, seven and nine blocks after the drop do not confirm a refund and ten do, two do not admit a funding and three do, while counting blocks alone seven would. Once the checkpoint passes the retarget, seven blocks suffice again. The depth's work equals seven times rust-bitcoin's work for the checkpoint's header. |
| [`mainnet.rs`](vault-spv/tests/mainnet.rs) | Ignored by default. With the header range that the regtest workflow pins, it verifies 32,258 mainnet headers in chains of 1,700 compact records, each header hashing to its mainnet hash, the first difficulty change and the cumulative work, and every header later than the median time past of the chain it extends. The pins derived from the real headers match the verifier's own record, ancestors' times and median time past at the range's tip, and the verifier's records and the real headers' times at the last block before the first difficulty change and at the first block after it. Pins without the period's first block or the tenth ancestor are refused. |
| [`final_chain.rs`](vault-spv/tests/final_chain.rs) | Proves the funding and the CSV refund in blocks below a stored checkpoint through header links, and reads the final evidence layout. Refuses links that miss the stored hash, a broken link, an empty or short range, a proof outside the linked headers, an orphaned block next to the final chain, and a 64-byte transaction. A refund in a 14-level block with a 3,128-byte coinbase and a 48-header link fill one send exactly, and its txid proof takes 163 bytes fewer. The same refund is proven beside a coinbase of 65,535 bytes. |
| [`core_regtest.rs`](vault-spv/tests/core_regtest.rs) | Reads the chain that Bitcoin Core mined. Checks every block's link, proof of work, Merkle root and witness commitment with rust-bitcoin, and that the vault outputs and the signed refund equal the ones the other tests build. Accepts the funding and the refund on the main chain, the reconfirmed refund on Core's heavier fork, and both through a final chain. Generates the contract's `core-fixture.txt`. |
| [`contract-spv/src/tests.rs`](contract-spv/src/tests.rs) | On the executor: the vault's lifecycle with SPV evidence, the registration rules for two vaults, a funding admitted and a refund recorded and delivered after the checkpoint passed their blocks, and an orphaned anchor held and re-anchored below the checkpoint. A link to a dropped checkpoint hash is refused, and so is a delivery before the claim's delay has passed. A checkpoint proposed on a private branch is replaced by the heavier public chain, and neither an early finalization nor one on a chain without the proposal succeeds. A held refund is replaced by a fee-bumped refund of the same output, above and below the checkpoint, after a re-anchor with the recorded txid fails. The contract's pinned checkpoint, ancestors' times and median time past are those the verifier derives from the regtest genesis header. A header one second more than two hours ahead of the Momentum's time is refused, even below a tip within the limit, and one exactly at the limit is accepted. After moves of 31, 8 and 3 blocks over times that step back and forth, the stored median time past and ancestors' times are exact, a header no later than that median is refused, and one a second later is accepted. A second deployment of the module refuses a funding that commits to the first. A call takes 370 headers and refuses one more. A caller pays for an admission beforehand and later admits a funding without a deposit, over 370 headers and beside a coinbase of 65,535 bytes, 82 KB in all. A miner's block at the edge of a call ties the public chain, which still finalizes the waiting proposal and then outweighs it, and a refund's record 322 blocks above the checkpoint proposes the full move. A finalization that comes too late starts a second delay, which a private branch does not survive, unless its chain reaches the edge, and a claim that comes too late is made again. |
| [`core_chain.rs`](contract-spv/src/tests/core_chain.rs) | On the executor, with Bitcoin Core's blocks: the lifecycle from admission through Core's reorganization to delivery, with a record from another caller than the owner refused, the same vault proven entirely below the checkpoint, advances that keep one checkpoint hash per 48 blocks, a miner's branch at the edge of a call that delivers nothing there, and after the checkpoint moves waits until the public chain outweighs it, a branch that a relayer overtook once, whose delivery waits a whole delay after it returns, a refund that Core's fork moved, whose delivery must wait for a hold, a re-anchor and a new claim, and a vault with its storage quota used up, which takes the public chain presented alone, also where it proposes the full move, and an advance over it from the reserve, so that the depositor's delivery from its branch fails. A refund is delivered over one header fewer than a call carries. It also measures the quota that each kind of call writes. |
| [`random_chains.rs`](contract-spv/src/tests/random_chains.rs) | On the executor, with random blocks, Momentums and calls, always the same ones for a seed. A public chain grows, a miner's branch outweighs it for up to 27 Momentums at a time or ties it at the edge of a call, and others present either chain with any of the three calls that carry headers only. A relayer presents the public chain at least every eight Momentums, moves the checkpoint by at least one block or only by 48, and finalizes what is due. The checkpoint and every hash that the vault keeps stay on the public chain, and no other hash stays. At most eight proposals wait, each with its leaves. In every other world the miner's branches that outweigh the public chain have fewer than eight blocks, as with a minority of the work, and there the checkpoint moves within 82 Momentums of the first moment at which the relayer proposes. In the rest it does so once the others have stopped. Now and then nobody can call the vault for longer than a proposal lives. The miner proposes a block of its branch just before and finalizes first afterwards. A branch that forks below a full move stays below that edge, where it would take the checkpoint, a known limit under [Open items](#open-items). |
| [`random_refunds.rs`](contract-spv/src/tests/random_refunds.rs) | On the executor, on the same kind of chains. A depositor whose refund only a branch of its own holds goes as far as the vault lets it, openly, quietly or only while its branch extends the vault's best tip, claims just before a pause longer than a claim lives and calls first after it, and nothing is delivered. An honest depositor, whose node follows the longest chain, gets its refund, proven by a block of the public chain, although others put it on hold, move it or replace it by the depositor's other refund whenever a branch allows that. |
| [`vault-spv-probe/src/tests.rs`](vault-spv-probe/src/tests.rs) | On the executor: the replaced calls in sequence, refusal of a redirected admission, a stale chain and a repeated delivery, and the gas figures above. |

Run the verifier tests from `vault-spv` with `cargo test --locked`. The
mainnet test needs `MAINNET_HEADERS` and `-- --ignored`; the regtest
workflow with `verify_mainnet_retarget` passed it with compact records at
`d860a33`. Run the probe with `vault-spv-probe/measure.sh <work-dir>`.
[Mainnet header run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50388197035/job/155458785858)

## SPV-checked vault

[`contract-spv`](contract-spv/src/lib.rs) is the contract version that the
in-contract path describes, as a regtest fixture. It keeps the deposit,
registration, authorization and refund rules of the
[registrar-backed contract](contract/src/lib.rs) and its storage namespaces.
Each registrar call becomes the probe's evidence-carrying call, and anyone may
relay the evidence.

| Registrar-backed call | SPV-checked call |
| --- | --- |
| `admit_funding` | `admit_funding` with the funding transaction proof |
| `record_bitcoin_refund` | `record_bitcoin_refund` with the refund's witness proof |
| `update_bitcoin_refund_anchor` with a zero block | `hold_bitcoin_refund` with a heavier chain that drops the anchor |
| `update_bitcoin_refund_anchor` with a block | `reanchor_bitcoin_refund` with the same refund in a new block |
| `approve_refund_delivery` | `approve_refund_delivery` with the refund proof on the best chain |
| None | `advance_checkpoint`, `finalize_checkpoint` and `present_chain` |

It differs from the probe in sixteen ways:

- No caller sets the checkpoint. Until the first `finalize_checkpoint`, the
  evidence starts at the constant `CHECKPOINT`, the regtest genesis block. A
  test checks the constant against `ChainPoint::genesis`. The contract does not
  call that function itself, because deriving the chain work costs a 256-bit
  division on every call.
- `register` and `authorize` are the registrar-backed contract's. A refund is
  recorded only for a registered vault and only by its registered owner,
  who alone may claim it. The record closes the payout path for good, and a
  private branch that extends a stale best tip can confirm a refund that the
  public chain never holds, even before the CSV delay could pass, so another
  caller's record could close that path for the price of seven blocks. A
  test refuses a relayer's record before the owner's.
- One call takes up to `MAX_HEADERS` headers, 370 in the fixture, and refuses
  more. The probe takes what one send holds. A test presents 185 and 370 headers
  and one more.
- An admission pays `ADMISSION_FEE` in ZNN for the 704 bytes of storage quota
  that its eight leaves take. It claims the fee once it succeeds, and a failed
  admission returns it; the contract keeps the fees, since no call pays them
  out. Anyone may still relay an admission, since the funding commits to its
  depositor. A test refuses an admission without the fee, with another amount
  and in QSR, and checks that a failed one returns it. `prepay_admission` takes
  the same fee for one admission that its caller makes later without a deposit,
  since Settlement takes none with a call in chunks. Another caller cannot use
  it, and an admission that fails keeps it. A test pays once and twice, tries
  both and then admits a funding over 370 headers beside a coinbase of 65,535
  bytes.
- A hold cancels a claim against the anchor it holds. Otherwise a claim
  fixed the recorded txid: if the heaviest chain then confirmed another
  refund of the output, such as a fee bump, no hold, replacement or delivery
  could follow, and the deposit stayed in custody. The owner claims again
  once the refund is re-anchored or replaced, so the delivery delay also
  covers the new record. A delivery ends holds. A test claims, holds,
  replaces, refuses the cancelled claim and delivers the replacement a full
  delay after its own claim. `REFUND_DELIVERY_BLOCKS` keeps the block that
  proved the refund at delivery.
- The checkpoint trails the presented tip by seven blocks instead of six. The
  section on reorganization depth asks for at least the deepest call's depth,
  which is the refund's seven blocks.
- It keeps checkpoint hashes, and every evidence-carrying call except the
  advance and its finalization has a variant that accepts a block the
  checkpoint has passed. Its evidence names a stored checkpoint and carries
  the headers from that block up to it:
  `checkpoint_height u32 | header_count u16 | headers | proof`. `FinalChain`
  checks that each header links to the next and that the last one hashes to
  the stored value. The stored hash fixes every header below it, so no proof
  of work is checked again.
- An advance only proposes a checkpoint, and `finalize_checkpoint` moves the
  checkpoint to it `CHECKPOINT_DELAY` Momentums later, 30 in the fixture, if the
  presented chain holds it. A chain that passes fork choice also becomes the
  best tip, and one that does not still finalizes, since every proposal that
  waits lies on the best chain. Anyone may advance, and an advance proposes the
  block `D` below the tip it presents, so a caller who cuts the public chain
  just above the checkpoint proposes a one-block move. If that proposal blocked
  every longer one on its chain until it was finalized, the same caller could
  then propose the next block and hold the checkpoint to one block per delay.
  With a delay longer than ten minutes on mainnet the checkpoint would fall
  behind the chain until no call from it reached the tip. If a higher proposal
  replaced a lower one instead, the caller could propose one block above
  another's just before its delay ended, and so restart it. The vault therefore
  keeps every proposal on a chain until the checkpoint passes it, each with the
  Momentum of its own proposal. While the presented chain holds them, an advance
  adds its block if that makes the full move of 48 blocks, or lies at least
  `PROPOSAL_STEP` blocks, 8, above the highest proposal while fewer than
  `MAX_PROPOSALS`, 7, wait. The full move may lie closer than 8 blocks above the
  highest, and that gap stays as the checkpoint moves, so without the limit a
  finalization that passed only the lowest proposal could leave room for one
  more each time, up to 48. With it, at most eight wait at once, and a call that
  drops or passes them all removes their 16 leaves and the bits' leaf, and a
  finalization from a checkpoint that is not a multiple of 48 also that
  checkpoint's hash, so 18 at most. On Core's blocks, a finalization that passes
  eight costs about 0.5 million gas more than one that passes one. A
  finalization stores the highest proposal whose own delay has passed: the ones
  below it go with the old checkpoint, and the ones above it keep waiting. A
  short or late proposal therefore restarts no other proposal's delay, only
  adding a finalization, and no block finalizes sooner than a full delay after
  its own proposal. A chain that does not hold some proposals, which fork choice
  makes heavier than the one that proposed them, drops them. The proposals lie
  on one chain, so the ones it keeps are the lowest. Any call that presents such
  a chain drops them, not only an advance, so the branch cannot finalize them
  once it is heavier again; a new proposal waits a full delay. An advance over a
  heavier chain succeeds even when it proposes nothing, so a heavier chain that
  one call takes can always be presented, whether or not it drops proposals. An
  advance whose tip is already the best tip and that has no block to add refuses
  with `CheckpointPending`. `present_chain` presents a heavier chain the same
  way and proposes no block of its own; at the edge it proposes the full move,
  as any call does. It refuses with `KnownTip` when its tip is already the best
  tip. Once the vault has a best tip, it writes no net new storage, even at the
  edge: while no proposal waits, three reserve leaves hold the quota of the
  first proposal's three, the proposals' bits, its hash and its Momentum. Making
  that proposal removes them, and removing the last proposal writes them back.
  The first best tip writes the reserve and the leaves for reorganizations and
  second delays, so none of the three needs a new leaf afterwards. Anyone may
  buy storage quota for any contract, so a caller who used up a vault's quota
  could otherwise buy what its own calls write while each relayer's answer,
  which proposed a block or wrote that leaf, failed. A test uses up the quota,
  presents the public chain without using any, advances over it from the reserve
  and refuses the depositor's delivery from its branch. Another does the same
  once the public chain runs far enough above the checkpoint, where the
  presentation proposes the full move from the reserve. An early finalization
  refuses with `CheckpointTooEarly`, one whose chain passes fork choice but
  holds none of the proposals with `PendingCheckpointDropped`, and one whose
  chain neither passes fork choice nor holds the highest proposal whose delay
  has passed with the fork-choice error. The vault keeps the proposals' heights
  as bits above the checkpoint, in one leaf, and each proposal's hash and
  Momentum in two more. A finalization takes the new checkpoint's work and
  fields from the chain it presents and removes the leaves of the proposals it
  passes. A test proposes a checkpoint on a private branch, lets the heavier
  public chain replace it, and checks that neither that branch nor a heavier one
  without the public proposal can finalize. Another drops a private proposal
  through an admission over the public chain, and a longer private branch then
  finds no proposal to finalize. A third proposes a private branch's block
  beside a public proposal, lets the heavier public chain drop it and propose
  its own, and finalizes that one at once after both delays. A fourth lets the
  public chain drop five private proposals in one advance, with their leaves,
  and a fifth presents a heavier public chain beside a proposal that it holds,
  with no block to add, so that a private branch's tip no longer passes fork
  choice. A sixth lets a miner's block at the edge of a call tie the public
  chain, which finalizes the waiting full move without fork choice and then
  outweighs the miner's tip, and a seventh checks that a refund's record 322
  blocks above the checkpoint proposes the full move and one 321 blocks above it
  does not.
- One advance moves the checkpoint at most 48 blocks (`MAX_ADVANCE`). A final
  proof carries the headers from its block up to the next stored checkpoint, so
  the gap between stored checkpoints bounds it. Without the cap, one
  permissionless advance over whole headers moved the checkpoint 95 blocks. A
  refund just above the old checkpoint then needed a 95-header link, 7,600
  bytes, which left about 540 bytes for a witness proof. The refund's proof from
  Core's two-transaction block takes 485 bytes, and the probe's from a
  4,001-transaction block 1,165 bytes, so a refund in any but the smallest
  blocks was stranded, as long as a call was one send. With the cap, a link
  takes at most 3,840 bytes, which leaves about 4.3 KB of one send for a witness
  proof. A 64-block cap left room for a coinbase of only 1,848 bytes in a
  14-level block, below one that a mainnet pool produced; 48 blocks leave 3,128
  bytes. A longer proof goes in chunks (see the open items).
- It keeps the hash of the current checkpoint and of each multiple of 48
  that the checkpoint has passed. A finalization stores the multiple it
  passes, if any, and drops the previous checkpoint's hash unless that is a
  multiple. A final link still ends within 48 headers of its block, at the
  next multiple or at the current checkpoint. When every advance kept its
  hash, advancing one block at a time could use about 5 MB of storage quota a
  year. The hashes now grow by one 96-byte leaf per 48 blocks, about 105 KB a
  year, however often anyone advances. A one-block move on Core's chain costs
  1,340,384 gas to propose and 1,493,494 to finalize, and leaves the stored
  total unchanged. A relayer derives the stored heights from the current
  checkpoint.
- A claim records its Momentum, and both delivery calls refuse with
  `DeliveryTooEarly` until `DELIVERY_DELAY` Momentums, 60 in the fixture, have
  passed since it, and with `ClaimExpired` from `CLAIM_LIFE` on, 120 in the
  fixture. A finalization records its Momentum too, and a delivery from evidence
  above the checkpoint refuses with `CheckpointJustMoved` until `MOVE_DELAY`
  Momentums, 18 in the fixture, have passed since it. A test on Bitcoin Core's
  blocks lets a miner's branch that holds the refund tie the public chain at the
  edge of a call, where the delivery refuses with `DeliveryAtEdge`, finalize the
  waiting full move and refuse its delivery until the public chain, presented
  within the wait, makes it stale. The vault also records the Momentum whenever
  the best tip moves to a chain without the one before, and a delivery from
  evidence above the checkpoint refuses with `ChainJustReorganized` until
  `DELIVERY_DELAY` Momentums have passed since it, or when its own chain would
  move the best tip so. A recent delivery reads that Momentum and the claim's
  anchor for about 70,000 gas, a call that reorganizes the best tip stores the
  Momentum for about 45,000 to 57,000 more, and every other call that presents a
  new tip searches down from its tip for the old one, for up to about 11,000 in
  these tests. A miner can put off recent deliveries this way, for the price of
  a branch without the best tip that outweighs it, about two blocks for each
  delay, and so can a stale block that a relayer presented; the relayer's answer
  is a reorganization too, and while the miner's tip is the best tip no honest
  chain delivers. Such a refund then takes the final delivery once the
  checkpoint passes its block. A recent delivery must also prove the refund in
  the claim's anchor, or it refuses with `RefundAnchorMismatch`: the same signed
  refund in a block that a branch mined later on the best tip would otherwise
  deliver in one call, without racing the public chain. A second test lets the
  miner's branch outweigh a tip that a relayer presented once after the claim,
  refuses its delivery until the branch has been the best tip for a whole delay,
  and makes it stale when the relayer answers within the delay. A third presents
  Core's fork, which holds the refund at 109 instead of the anchor at 108,
  without a hold, and refuses its delivery until a hold, a re-anchor and a new
  claim have waited a whole delay.
- An old proposal or claim does not count. The delays run on while nobody can
  call the vault, as while Settlement pauses its domain, so a miner who proposes
  a block of its branch just before could finalize it right after, and its
  depositor could deliver a forged refund. A finalization `PROPOSAL_LIFE`
  Momentums or more after the proposal moves nothing. It records its Momentum,
  from which a second delay runs, and a finalization between `CHECKPOINT_DELAY`
  and `PROPOSAL_LIFE` Momentums later stores the proposal, unless a heavier
  chain dropped it. One that comes sooner refuses with `CheckpointTooEarly`, and
  one that comes later starts another. No call changes a proposal's own
  Momentum. A caller could otherwise make an older proposal wait again and
  finalize a younger one of its own first. A chain of `MAX_HEADERS` does not
  wait: nobody could present a heavier one, and only a move of the checkpoint
  lets a call reach higher. The first best tip writes the leaf for that
  Momentum, so a late finalization needs no new one. A delivery refuses with
  `ClaimExpired` once the claim is `CLAIM_LIFE` Momentums old, and only then,
  and only before a delivery, can the owner claim again, which starts the
  delivery delay again. Tests finalize a private branch's block one Momentum
  before the limit, where the vault still takes it, and at the limit, where the
  public chain drops it within the second delay. They start second delays for a
  proposal that nobody disputes, pass a late proposal with a younger one, and
  let the public chain finalize a late one at the edge of a call although a
  miner called first. Another delivers nothing on an old claim and pays once on
  a new one. Before this rule the random worlds with pauses found both attacks
  within twelve worlds.
- A held refund can be replaced by another CSV refund of the same output,
  proven through the block's witness commitment (`replace_bitcoin_refund`
  and `replace_final_bitcoin_refund`). The depositor can sign more than one
  refund, and its sequence signals replacement, so a fee bump can confirm in
  place of the recorded refund after a reorganization. A re-anchor needs
  the recorded txid, so without the replacement the anchor stayed on hold
  and the deposit could not be claimed. The refund pays its fee from the
  vault output, and a fee bump replaces it instead of adding an input, so
  `check_csv_refund` keeps its one input and one output.
- Every chain presented above the checkpoint must keep each header's time
  within two hours after the Momentum's time, or the call refuses with
  `TimeTooNew`, and after the checkpoint's median time past, or it
  refuses with `TimeTooOld`. The checkpoint's fields keep that floor, the
  finalization's Momentum and the times of the checkpoint's two nearest
  ancestors, and a leaf that only a finalization reads keeps the seven
  before them. The executor tests run on a clock that starts on 1 January
  2026, ten seconds per Momentum, which leaves the fixtures' blocks from
  2011 in the past. A test mines blocks whose times step back and forth,
  finalizes block 31 and then blocks 39 and 42, moves of eight and three
  blocks, and checks each stored median time past and the ancestors' times.
  It then refuses a branch whose first block above 42 is no later than the
  median time of blocks 32 to 42 and accepts one whose first block is a
  second later.
- An admission's two confirmations and a refund's seven must also carry
  the work of as many blocks at the checkpoint's difficulty. The regtest
  chains keep one difficulty, so this asks for no more blocks there. A
  verifier test on mainnet headers shows it across a real drop.
- Recording a refund does not compare the admitted funding block or
  height. A valid CSV refund spends the admitted outpoint, so Bitcoin
  consensus already fixes that the funding is in the chain and that the CSV
  delay passed. A reorganization that moves the funding to another block
  could otherwise refuse a valid refund for good: the funding-block check
  in the recent call until the checkpoint passed it, and the height check in
  both calls.

| Call | Final variant | What the links show |
| --- | --- | --- |
| `admit_funding` | `admit_final_funding` | The funding output is in a final block. |
| `record_bitcoin_refund` | `record_final_bitcoin_refund` | The refund's block is final; so is its funding, which it spends. |
| `hold_bitcoin_refund` | `hold_final_bitcoin_refund` | The final chain holds another block at the anchor's height. |
| `reanchor_bitcoin_refund` | `reanchor_final_bitcoin_refund` | The same refund is in a final block. |
| `replace_bitcoin_refund` | `replace_final_bitcoin_refund` | Another refund of the same output is in a final block. |
| `approve_refund_delivery` | `approve_final_refund_delivery` | The claimed refund is in a final block. |

An anchor proven below the checkpoint records the maximum chain work, so no
later chain can put it on hold. The delivery commitment of the final variant
binds the stored checkpoint's height and hash instead of the presented tip.

[`check.sh`](contract-spv/check.sh) builds the vault with the SDK and executor
that [`upstream.sh`](upstream.sh) pins. The executor's test server runs every
call at Momentum zero and refuses a payload above 8,192 bytes. `check.sh`
therefore first applies three [patches](contract-spv/harness): an optional
Momentum on the server's call and deposit commands, `TestDomain::set_momentum`
in `zeno-testing`, and calls that the server runs as Settlement's chunked inputs
once their payload is longer. They leave execution and metering unchanged. The
first two stand in for the change requested as
[Zeno-L2/zeno-executor#3](https://github.com/Zeno-L2/zeno-executor/issues/3). A
fourth patch belongs to the module: it gives the contract room for a payload of
98,304 bytes instead of 8,192 and a stack that holds it. It then runs the
executor tests on the probe's fixture and on Bitcoin Core's chain, and plays
random chains and refunds.

The probe and the vault bind their contract ID in the admission commitment. The
executor derives the ID from the deployer, the deployment's input index and the
chain ID. Both test suites therefore deploy at input 20, after calls to a
missing contract that fail validation, so both contracts get the one ID that the
committed fixtures bind.

The lifecycle test admits the funding through its proof and checks that a
relayer can neither redirect it nor change its asset. It then registers the
deposit and authorizes the payout. The CSV refund removes the authorization
and refuses a second one. The test holds and re-anchors the refund across the
reorganized branch, then claims it and checks that delivery withdraws the
registered deposit once. A second test applies the registration and
authorization rules to two vaults. The `spv-vault` job of the
[Zeno checks](../../.github/workflows/zeno-checks.yml) runs this script and
`measure.sh` on every pull request and prints each call's gas. Both scripts
give the same figures on that hosted Linux runner and on a local arm64 macOS
build, because the module bytes do not depend on the build host. They did
depend on the work directory. Cargo hashed the absolute path of the
verifier, a path dependency outside the SDK's directory, into its symbols,
so two devnet runs deployed `9dfa7d45…` and `26f840b0…` from the same
source, with the same gas. Both scripts now copy the verifier into the SDK's
directory and exclude it from the workspace. `check.sh` then requires the
hash that [`code-hash.txt`](contract-spv/code-hash.txt) records, so the
vault's code hash changes only when its code or a pin does. The probe's
figures appear in the job's log for `7a6f504`.
[Pinned run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/49908710895/job/153815621990)
Later changes made the vault's module larger: dropping checkpoint hashes,
the delivery delay, refund replacement and the two-step advance add about
23,000 gas to each call, including those on Core's blocks below. Storing the
claim's Momentum adds about 58,000 gas to `claim_refund` and checking it
about 50,000 to each delivery, while dropping the funding checks saves
about 89,000 when a refund is recorded. The harness patches left the
probe's figures unchanged, which shows that they leave metering alone.
Binding the contract ID adds 615 to 842 gas to an admission and 206 to a
delivery above the checkpoint, in the probe as in the vault; the new
fixture bytes move a few other figures by less than 250. Bounding header
times makes the instrumented module six 32-byte words larger, which adds
900 gas to every call, and the check adds about 22 gas per header above the
checkpoint and about 30 per call that presents them; a final proof checks
no time; those figures appear in the job's log for `a6d2442`, where the
probe's figures did not change.
[Gas run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50332387431/job/155263187246)
Asking each depth for the work at the checkpoint's difficulty made the
verifier keep the block work that the header check derives for each
period. Neither that depth nor the work behind a block divides 256-bit
numbers again, which saves about 170,000 gas in every call that checks a
depth or proposes a checkpoint, in the probe as in the vault. The larger
modules add 7,359 gas to every call in the vault and 2,400 in the probe.
The probe's figures under [Measured cost](#measured-cost), the figures
below and those on Core's blocks include both. They appear in the job's
log for `ede64f9`.
[Gas run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50357081130/job/155349148173)
Carrying compact headers above the checkpoint shrinks that evidence by 45
percent: the hold over 17 headers takes 750 bytes instead of 1,362. Gas
rises a little instead. Rebuilding each header and keeping its hash adds
1,413 gas per header in the vault, net of the smaller payload, and every
call that presents headers pays about 33,000 more, mostly to clear the
`ChainHashes` buffer. The chain now counts a period's work at once, so a
call that checks a depth or proposes a checkpoint no longer pays 620 gas
for each block it adds up, and every header costs the same in every call.
The larger modules add 5,865 gas to every call in the vault and 6,165 in
the probe. Final proofs carry whole headers and cost little more than the
module's share extra. Storing each finalization's Momentum in a leaf of its
own added about 27,600 gas to a finalization, and checking it about 17,100
to a delivery above the checkpoint. That Momentum now lives in the
checkpoint's fields, which every call reads, beside the floor on header
times and the two nearest ancestors' times, and a leaf that only a
finalization reads and writes keeps the seven before them: a finalization
pays about 14,000 to 16,000 more than with the Momentum's own leaf, and a
delivery above the checkpoint about 23,400 less. The floor's check adds
about 5 gas per header. Storing the Momentum of each reorganization of the
best tip in a leaf of its own adds about 27,000 to 30,000 gas to the call
that presents the first best tip, which writes the leaf, about 29,000 to
41,000 to each call that reorganizes the best tip, which rewrites it, and
about 19,000 to a delivery above the checkpoint, which reads it, and
reading the claim's anchor there adds about 51,000 more. Finding the old
tip among a chain's headers adds up to about 11,000 to every other call
that presents a new tip. Checking that the owner records a refund adds
about 2,050. Holding the first proposal's quota in three reserve leaves
adds about 72,000 to 105,000 gas to the call that writes them, the first
best tip or a finalization that passes the last proposal, about 54,000 to
59,000 to the call that makes the next proposal, which removes them, and
about 92,000 to 109,000 to a call that presents the first best tip and
makes the first proposal, which does both. Checking and claiming the
admission fee adds about 8,700 to an admission. The larger modules add
about 22,000 gas to every call since `8060df7`. Those
figures, for the module at `a822c99`, appear in that revision's `spv-vault` job
log.
[Gas run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50712024401/job/156484450703)
Telling an old proposal or claim from a fresh one adds 1,500 gas to every call
through the larger module, about 30,000 to the call that presents the first best
tip, which writes one more leaf, and about 48,000 to a claim, which reads two
more. Up to 370 headers in a call and prepaid admissions add about 6,700 gas to
every call through the larger module and its memory. A call that presents
headers still pays about 26,000 less, since the buffer for their hashes is no
longer cleared on the stack. The figures below include all of that. The
`spv-vault` job of every pull request prints them.

| Call | Evidence | Gas |
| --- | ---: | ---: |
| `admit_funding` | 1,302 B | 3,077,546 |
| `admit_final_funding`, six linked headers | 1,566 B | 2,650,649 |
| `register`, with the ZNN deposit | 0 B | 783,996 |
| `authorize` | 0 B | 875,238 |
| `record_bitcoin_refund` | 1,871 B | 3,588,055 |
| `record_final_bitcoin_refund`, one linked header | 1,251 B | 2,515,030 |
| `hold_bitcoin_refund` | 750 B | 2,058,020 |
| `hold_final_bitcoin_refund`, one linked header | 86 B | 920,148 |
| `reanchor_bitcoin_refund` | 1,744 B | 3,208,505 |
| `reanchor_final_bitcoin_refund`, one linked header | 1,080 B | 2,131,845 |
| `replace_bitcoin_refund`, 24 headers | 2,223 B | 3,996,056 |
| `replace_final_bitcoin_refund`, seven linked headers | 1,731 B | 2,848,849 |
| `claim_refund`, no evidence | 0 B | 927,206 |
| `approve_refund_delivery` | 1,744 B | 3,575,989 |
| `approve_final_refund_delivery`, one linked header | 1,080 B | 2,416,342 |
| `advance_checkpoint`, a proposal over 17 headers | 750 B | 1,764,419 |
| `finalize_checkpoint`, 17 headers | 750 B | 1,928,686 |
| `advance_checkpoint` dropping five proposals, 49 headers | 2,158 B | 3,811,916 |
| `advance_checkpoint`, the full move beside six proposals, 185 headers | 8,142 B | 10,274,234 |
| `finalize_checkpoint` passing seven proposals, 185 headers | 8,142 B | 10,830,892 |
| `advance_checkpoint`, the same over 370 headers | 16,282 B | 19,655,214 |
| `finalize_checkpoint`, the same over 370 headers | 16,282 B | 20,173,392 |
| `finalize_checkpoint` without fork choice, 48 headers | 2,114 B | 3,489,692 |
| `finalize_checkpoint` starting a second delay, 16 headers | 706 B | 1,680,338 |
| `record_bitcoin_refund` proposing block 48, 322 headers | 15,335 B | 19,265,526 |
| `admit_funding`, prepaid, 370 headers beside a coinbase of 65,535 bytes | 82,074 B | 33,319,830 |

Each figure includes the executor's charge for the larger module. The calls over
185 headers and more need more than the executor's default plasma limit of 10
million, so their tests give them 24 million; each further proposal passed or
dropped adds about 70,000. A final proof hashes each linked header once and
checks no work, so it costs less than a proof above the checkpoint over the same
blocks.

### Blocks mined by Bitcoin Core

The fixtures above come from rust-bitcoin. To check that the vault accepts
what Bitcoin Core produces, [`regtest_vault_spv_core.py`](../../tests/regtest_vault_spv_core.py)
mines a chain on Bitcoin Core 32.1 regtest and writes its blocks to
[`core-regtest.txt`](vault-spv/tests/core-regtest.txt):

- 101 blocks, so that block 1's coinbase matures;
- the vault funding at height 102, with the admission commitment for the
  contract tests' depositor, asset and recipient;
- the depositor's CSV refund at 108, the first height the leaf allows, and
  six descendants up to 114;
- a fork from 107 that leaves the refund out of its block 108, reconfirms the
  same refund at 109 and ends at 120.

Core validates every block, including the refund's Taproot script-path
signature and its relative lock time. The script signs with fixed keys and
BIP 340 nonces without auxiliary randomness, and it sets each block's time
with `setmocktime`, so every run mines the same bytes. The
[regtest workflow](../../.github/workflows/regtest.yml) mines the chain again
and requires the committed copy byte for byte; at `7a6f504` Bitcoin Core on
the x86_64 runner mined the same bytes as the arm64 build that produced it.
[Pinned run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/49908710725/job/153815620260)
[`core_regtest.rs`](vault-spv/tests/core_regtest.rs) checks that the refund
is byte-identical to the one rust-bitcoin and libsecp256k1 sign for the other
tests, and it derives the contract's call arguments from Core's blocks.
The generator's `fixture` command mines both branches through the `main`
and `fork` stages that the devnet run below calls on a running node, for its
own chain ID, contract ID and depositor. [`test_regtest_vault_spv_core.py`](../../tests/test_regtest_vault_spv_core.py)
runs the stages against the committed blocks, without a node: each block's
time and transactions must match the committed copy.

The contract tests in [`core_chain.rs`](contract-spv/src/tests/core_chain.rs)
first advance the checkpoint, as relayers would. Before compact headers they had
to, because from the genesis checkpoint the funding proof needed 103 headers,
more than one send held. One advance over the first 100 headers proposes block
48, the most one advance moves it, and its finalization stores it; records from
genesis, or from block 94, are then hashed onto block 48 and miss the target.
The first test then admits the funding, registers and authorizes the deposit,
refuses a relayer's record of the refund at 108 and records the owner's, holds
the anchor on Core's heavier fork, refuses a re-anchor from the stale branch,
re-anchors at 109, claims and delivers. The second test advances twice along the
fork to 120, which stores blocks 96 and 113, then admits the funding, records
the refund and delivers it through final proofs. A third test advances one block
at a time and then past blocks 48 and 96, and checks which checkpoint hashes
remain. A fourth proposes block 1 over a chain cut at block 8 and block 23
beside it over 30 headers. One Momentum before block 1's delay ends, the chain
to 31 becomes the best tip without proposing block 24, since that lies within 8
blocks of block 23, while block 41 joins them and block 48, the full move, joins
them 7 blocks above it. The finalizations then store block 1 at its delay's end,
block 23 one Momentum later with blocks 41 and 48 left waiting, and block 48 a
full delay after its own proposal. A fifth proposes blocks 1 to 46 nine apart
and then the full move, and finalizes the lowest proposal once a Momentum while
it proposes a block 8 above the highest and the new full move. Once seven wait,
only the full move joins them, so no more than eight wait, and one finalization
passes all eight and removes their leaves. A sixth lets a miner's branch that
holds the refund tie the public chain at the edge of a call, where the vault
delivers nothing, and finalize the waiting full move, and refuses its delivery
through the move delay, by whose end the public chain has made the branch stale.
A seventh records a refund on a miner's branch, claims it and lets a relayer
present the heavier public chain once. When the claim's delay has passed, the
branch outweighs that tip but cannot deliver. Once presented, it waits a whole
delivery delay, within which the relayer's answer makes it stale, and only a
branch that stays the best tip for a whole delay delivers. An eighth records the
refund at 108 and lets a relayer present Core's fork, which holds it at 109,
without a hold. The delivery from the fork is refused, since it does not prove
the anchor, until a hold cancels the claim and the refund is re-anchored at 109
and claimed again. A ninth uses up the vault's storage quota once the refund is
recorded and claimed from the depositor's branch. The public chain presented
alone uses no quota, an advance over it then proposes from the reserve, and the
depositor's delivery, with the quota it bought, is stale. A tenth does the same
with the public chain 334 blocks above the checkpoint, where the presentation
itself proposes the full move from the reserve. An eleventh measures the quota
that each kind of call writes, as the relayer counts it: 576 bytes for the first
best tip, 168 for a proposal beside a waiting one, none for the first proposal,
308 for the first finalization when a proposal stays and 476 when none does,
none for a later finalization from a checkpoint that is not a multiple of 48
when it passes no multiple, and 96 for one that passes one. A twelfth delivers a
refund over 369 headers, one fewer than a call carries, and nothing over 370.
Each block holds only the coinbase and one transaction, so these branches are
one level deep and cost less than the fixture's 12-level branches. The recent
calls present 16 more headers than they did under a 64-block cap, because the
first advance stops at block 48.

| Call on Core's blocks | Evidence | Gas |
| --- | ---: | ---: |
| `advance_checkpoint`, 100 headers | 4,402 B | 6,070,419 |
| `finalize_checkpoint`, 100 headers | 4,402 B | 6,120,334 |
| `advance_checkpoint` one block, 8 headers | 354 B | 1,340,384 |
| `finalize_checkpoint` one block, 8 headers | 354 B | 1,493,494 |
| `advance_checkpoint` past block 48, 54 headers | 2,378 B | 3,672,952 |
| `finalize_checkpoint` past block 48, 54 headers | 2,378 B | 3,869,860 |
| `advance_checkpoint` beside a one-block proposal, 30 headers | 1,322 B | 2,422,856 |
| `advance_checkpoint` of the full move beside three proposals, 55 headers | 2,422 B | 3,680,946 |
| `finalize_checkpoint` of block 23, leaving two proposals, 54 headers | 2,378 B | 3,794,746 |
| `finalize_checkpoint` passing eight proposals, 55 headers | 2,422 B | 4,430,149 |
| `admit_funding`, 55 headers | 2,822 B | 4,436,665 |
| `record_bitcoin_refund`, 66 headers | 3,391 B | 5,091,971 |
| `hold_bitcoin_refund`, 67 headers | 2,950 B | 4,596,008 |
| `reanchor_bitcoin_refund`, 67 headers | 3,264 B | 4,712,420 |
| `approve_refund_delivery`, 67 headers | 3,264 B | 5,079,923 |
| `approve_refund_delivery`, 369 headers | 16,552 B | 20,662,470 |
| `present_chain` proposing block 96, 334 headers | 14,698 B | 17,898,567 |
| `present_chain` with the public chain, 68 headers | 2,994 B | 4,260,570 |
| `admit_final_funding`, 12 linked headers | 1,366 B | 1,910,649 |
| `record_final_bitcoin_refund`, 5 linked headers | 891 B | 1,680,612 |
| `approve_final_refund_delivery`, 5 linked headers | 720 B | 1,581,924 |

### Relayer evidence

[`spv_evidence.py`](../../vault_evidence/spv_evidence.py) builds each call's
evidence from Bitcoin Core's blocks, which it reads over RPC. It takes the
contract's stored checkpoint heights, the highest being the current one:

- a block above the checkpoint gets recent evidence, with headers from just
  above the checkpoint to the node's tip;
- a block at or below it gets final evidence, with headers up to the lowest
  stored checkpoint at or above the block, and the final variant of the call.

It refuses evidence over more headers than the vault takes and beyond the 98,304
bytes that the vault reads, counting the selector and the call's other
arguments. Sending more than 8,192 bytes in chunks is the caller's matter.
Recent evidence carries compact records and final evidence whole headers. An
advance reports the height that the contract will propose; `finalize_checkpoint`
takes the same evidence. `--max-headers` and `--depth` name the vault's
`MAX_HEADERS` and `CHECKPOINT_DEPTH` where they are not the fixture's.
`--checkpoint` takes the contract's current checkpoint height and derives the
stored heights from it; `--stored` lists them instead.
[`test_spv_evidence.py`](../../tests/test_spv_evidence.py) checks the proofs
against the Rust encoder. It rebuilds, byte for byte, every argument that the
contract tests pass to the vault on Bitcoin Core's blocks, and reads the blocks
through the RPC calls that Bitcoin Core serves.

`answer_proposal` tells a relayer what to do about a proposed checkpoint.
It takes the proposal's height and hash, which the vault keeps in
`proposed` and `proposal_hashes`. When the node's chain holds the
proposed block, it returns `finalize_checkpoint` evidence for use once the
delay has passed. Otherwise it returns `advance_checkpoint` evidence from
the node's chain, which replaces the proposal if that chain is heavier than
the vault's best tip. The tests answer a proposal on Core's fork from a node
on each branch, and the devnet run below uses it for its first finalization.

```bash
python3 -B -m vault_evidence.spv_evidence --rpc-port 18443 --cookie <datadir>/regtest/.cookie --checkpoint 113 approve_refund_delivery --txid <refund txid>
```

The builder does not read the contract or submit the call. The devnet run
below reads the checkpoint from the vault's proven state and submits what the
builder makes.

### Standing relayer

[`spv_relayer.py`](../../vault_evidence/spv_relayer.py) decides a relayer's next
call from the vault's proven state and the relayer's Bitcoin node. It takes the
checkpoint's height and hash, the best tip's hash and work, each proposed
checkpoint's height, hash and Momentum, the Momentum of the last second delay,
and the frontier Momentum. `--max-headers`, `--depth`, `--delay` and `--life`
name the vault's parameters where they are not the fixture's. It counts the work
of the headers that an advance would present, as the vault's fork choice does,
and returns one action:

| Action | When | Call |
| --- | --- | --- |
| `finalize` | The node's chain holds every proposal and the vault's best tip, and the lowest proposal's delay has passed; the call stores the highest whose own delay has passed | `finalize_checkpoint` |
| `renew` | The same, but each proposal has waited for `PROPOSAL_LIFE`, no second delay runs, and the node's chain does not reach the edge of a call, `MAX_HEADERS` above the checkpoint; the call only starts a second delay | `finalize_checkpoint` |
| `replace` | The node's chain does not hold every proposal and is heavier than the vault's best tip; the call drops them, and either stores the highest proposal it holds whose delay has passed, once the lowest one's has, or proposes the chain's block if the vault takes it | `finalize_checkpoint` once that delay has passed, otherwise `advance_checkpoint` |
| `queue` | The node's chain holds every proposal, none of whose delays has passed, and the vault's best tip, and is heavier, and its block lies above the highest proposal by at least the refresh interval, 8 blocks and as many as that one lies above the one below it, or the checkpoint, while fewer than seven wait, or is the full move of 48 blocks | `advance_checkpoint` |
| `overtake` | The node's chain does not hold the vault's best tip and is heavier, and holds every proposal; the call proposes the chain's block if the vault takes it. Once the lowest delay has passed, it is enough that the node's whole chain, beyond that edge, is heavier; a proposal that has waited for `PROPOSAL_LIFE` then takes a chain up to the edge | `advance_checkpoint`, or `finalize_checkpoint` once the lowest delay has passed |
| `advance` | Nothing is proposed, and the checkpoint can move at least the refresh interval | `advance_checkpoint` |
| `wait` | The node's chain holds every proposal and the vault's best tip, no proposal's delay has passed, or only that of proposals that wait for a second one, and the action names the Momentum at which the first one ends, and whether the node may let the relayer propose first, which only the full move rules out. Also while only the node's whole chain, beyond the edge, outweighs a best tip that it does not hold, before the lowest proposal, which it holds, has waited out its delay; the relayer then decides again at that Momentum, or after each interval | None |
| `behind` | The vault has seen a chain at least as heavy as the node's, and no `overtake` applies, or the node has no block above the checkpoint while a proposal or the best tip is above it | None |
| `disconnected` | The node's chain does not hold the vault's checkpoint | None |
| `idle` | Nothing else applies | None |

The relayer submits evidence that fork choice would refuse only to a
finalization, which takes it.
`behind` and `disconnected` need the operator: the node lags, or the vault's
checkpoint is on a branch that the node does not follow. A proposal that the
node's chain does not hold, met by `behind`, becomes the checkpoint after its
delay unless a heavier chain reaches the vault first.

A best tip that the node's chain does not hold came from a chain that another
call presented, such as the record of a forged refund on a private branch. That
chain passes fork choice until a heavier one reaches the vault, so an `overtake`
presents the node's chain once it is heavier, however few blocks the checkpoint
then moves. An advance over a heavier chain succeeds whether or not the vault
takes a block of it, so the `overtake` presents the chain at once, beside
proposals that wait too, and proposes its block where the vault takes one. Once
the lowest delay has passed, the finalization overtakes instead, also when the
best tip ties the node's chain at the edge: the checkpoint then moves, and the
next round's advance reaches past that tip.

Unless the full move is proposed, the relayer does not wait out the delay with
one read: it reads its node again after each interval, so that it can propose
its own block beside a proposal that a caller cut short to hold the checkpoint
back. It proposes beside others only a block at least as far above the highest
one as that one lies above the one below it, or the full move, so it does not
propose again over its own proposals for every new block. A spent budget
withholds a `queue`, since the lower proposals still move the checkpoint, but
not a `replace` that drops proposals the node's chain does not hold, which could
otherwise finalize after their own delays. Once the node's tip lies `EDGE`
blocks above the checkpoint, 322 in the fixture, it withholds no call at all,
for the reason that the next section gives.
[`test_spv_relayer.py`](../../tests/test_spv_relayer.py) checks each action on
Bitcoin Core's main and fork chains, and the work it counts against Core's.

Each round the relayer reads every block above the checkpoint from its
node, but only by its 80-byte header, with `getblockheader`: the checkpoint
calls present headers alone, and a whole mainnet block can take megabytes.
[`spv_evidence.py`](../../vault_evidence/spv_evidence.py) reads headers
alone for those calls too, from just above the checkpoint, and for a hold.
For a transaction proof it reads only the block that holds the transaction
whole. A node with a transaction index names that block; otherwise the
builder reads each block's list of transaction IDs, down from the tip, until
it finds the transaction. The RPC client accepts up to 8 MB for that block,
the hex of the largest block that Bitcoin allows, and 2 MiB for any other
result.

A relayer can read several nodes, with one `--rpc-port` and one `--cookie`
for each. It decides from the heaviest chain among the nodes that hold the
vault's checkpoint, the first of equals, and reports each node's status.
With several nodes it raises an alert for each other node:

- whose RPC failed;
- whose tip is below the checkpoint;
- whose chain does not hold the checkpoint;
- that follows a branch no heavier than the chosen node's;
- or that lags the chosen node by three blocks or more.

If no node holds the checkpoint, the action is `disconnected`, or `behind`
when every node that answered is below it. The tests give the nodes Core's
main and fork chains in both orders, lagging and failing nodes, and a node
that fixes the checkpoint's hash before the first finalization.

[`spv-relayer.ts`](spv-relayer.ts) runs the rounds. Each round reads the vault's
state, runs the decision and submits the call that it names. Then it waits for
the Momentum at which the lowest proposal's delay ends, or sleeps. While it
waits, it reads the vault again after each interval. A heavier branch can
replace a proposal during its delay, and the answer must land before the new
proposal's delay ends, which can come right after the old one's. A call on a
private branch, such as a forged refund's record, can instead keep every
proposal and make a block that the node does not hold the best tip, and the
answer must land before the delivery delay ends, which can come before the
proposal's. A changed checkpoint, best tip or proposal therefore starts the next
round at once. A tie at the edge leaves the relayer only the move delay after
the next finalization, so it then waits for the lowest proposal's delay to end
instead of an interval. Where the node may let it propose first, the next round
starts after one interval, or when the delay ends if that comes sooner. The
caller supplies the reads, the decision and the submission, so the loop holds no
keys or clients of its own.

The loop raises an alert when a condition that needs the operator begins, and
clears it when the condition ends. The conditions are `behind`, `disconnected`,
an alert about a node, a spent gas budget, a vault with less storage quota left
than its next call can need, where the caller sets a limit, a vault with less
storage quota left than the limit, `paused` while Settlement does not take every
call, `unsettled` once an input has waited for a batch for a whole checkpoint
delay, and, beside an executor of the operator's own, `executor` while that one
is down, behind Settlement or at a standstill, and `gateway` while the domain's
gateway shows no state. A relayer that stands by for others raises `stepped-in`
once it has made a call that it leaves to them, until another one makes one.
Where the caller reads the relayer's own account, `funds` begins once its ZNN
pays for fewer than 20 calls over as many headers as the vault takes, and
`plasma` once its fused QSR gives less than twice what one block of such a call
needs at the present price. The loop does not send a call that Settlement would
refuse: none during a pause of submissions, and none of more than 8,192 bytes
while the domain's status is paused. It wakes at the Momentum at which a pause
of submissions ends. Each round reports the quota left when the view carries it.
A budget counts each call's gas over a window, such as a day. It withholds calls
while the calls in the window have used its limit, so the last call can overrun
the limit by its own gas. It never withholds an answer to a proposal or a best
tip that the node's chain does not hold: that proposal could be finalized once
its delay passed, and that best tip could deliver a forged refund once the
delivery delay passed, so the relayer answers it and keeps the budget's alert
raised. Nor does it withhold any call once the chosen node's tip lies `EDGE`
blocks above the checkpoint. A private branch that forks below a full move and
presents the edge first would otherwise take the checkpoint, and an operator's
budget would decide when. The calls that keep the checkpoint closer than that
cost at most what moving it at the chain's pace costs, about 23 million gas a
day. Each answer needs new blocks, because the node's chain must carry more work
than the vault's best tip, so answers can overrun a budget by at most one call
per block. A relayer set to keep running alerts on `disconnected` and on a
failed round, such as a read that failed, and tries again after its interval.
Otherwise either one stops it. A caller can also stop the loop between rounds.

Several relayers can serve one vault, and two of them can submit the same call,
such as two finalizations of one proposal when its delay ends. The later call
reverts, and the budget counts its gas: a later finalization fails before its
evidence is read, but a later advance fails only after its headers are checked,
at nearly the full call's gas.

So a relayer can stand by for others. It leaves them each call that can wait for
as many Momentums as its operator says, up to half the time between a proposal's
delay and the age at which it waits again, and makes it itself if the vault
still asks for it then. An answer to a foreign chain cannot wait, and neither
can a move of a checkpoint that lies `EDGE` blocks behind its node's tip.

After a revert the loop reads the vault again. If the checkpoint, the best tip
or the proposal has changed since the round read them, another call came first,
so the round records the lost race and the next round starts at once, with no
alert. A revert that the vault's state does not explain fails the round, with
the alerts that the round found, and the loop sends no call with the same
evidence again until the vault's state changes, its quota left grows by 64
bytes, one leaf's overhead, or 360 Momentums pass, about an hour, since time
alone can cure a revert such as a header too far ahead; the round's failure and
any `quota` alert stay raised meanwhile. A call that keeps failing, an answer
past a spent budget included, therefore costs at most one call for each new
block, change of the vault, real purchase of quota or hour. The decision says
whether its evidence presents a chain heavier than the vault's best tip, up to
the tip that one call reaches. A call with such evidence that the vault refuses
for want of storage quota is different: presenting the same chain needs none
once the vault has a best tip, so the loop sends `present_chain` with the same
evidence at once and raises `quota`. The vault then still takes the node's chain
as its best tip, and a caller who buys quota for its own calls cannot keep a
private branch there. The round reports `presentedOnly` and that call's gas and
does not count as the decided call. If that call reverts too, the loop reads the
vault again in the same way, so the round fails unless another call came first.
The loop also counts the quota that the decided call writes, as the vault's
tests measure it: 576 bytes for the first best tip; 168 for a proposal beside a
waiting one, none for the first proposal, which the reserve covers, and none for
a replacement, which drops a proposal first; and for a finalization, 96 for the
new checkpoint's hash and 96 more for a multiple of 48 that it passes, less 96
for the old checkpoint's hash unless that is a multiple, plus 380 for the
checkpoint's other leaves the first time, less 168 for each proposal that it
passes, plus 168 when it passes the last one, whose bits give way to the
reserve. With less quota left than that, the loop raises `quota`. A call whose
evidence presents a heavier chain, an answer by either method or a finalization
over a newer tip, then goes as `present_chain` at once rather than after a
failed call, and any other call waits, since it could only fail. An answer whose
node's chain is heavier only beyond the edge carries headers up to the proposal
alone and presents nothing, so it waits too.
[`spv-relayer.test.ts`](spv-relayer.test.ts) checks the loop with scripted
rounds.

[`spv_vault_world.py`](../../tests/spv_vault_world.py) plays the same loop and
the same decisions against the contract on the executor. In its worlds blocks
arrive at random, and a miner's branch outweighs the public chain for minutes at
a time or ties it at the edge of a call. A branch that forks below a full move
stays below the edge, as in the contract's worlds. In half of the worlds
Settlement takes no calls for 20 to 45 minutes now and then; the miner proposes
and claims just before and calls first afterwards. The miner's depositor forges
a refund, strangers make short proposals, nodes lag or fail, and the relayer
restarts, uses up its gas budget for an hour or a day, or finds the vault's
quota used up. In a third of the worlds a second relayer runs with nodes and
options of its own, in most of those as a standby. Neither knows of the other,
and each is down at times, for an hour on average, though not before the other
has run for long enough to show the vault the public chain. The miner has as
much luck as leaves the relayer the time that it needs, its interval and 100
seconds for a round that has just begun and for a call. Each relayer that runs
then has to do its duty in every world:

- A best tip that is not on its nodes' chain gives way within that time to a
  heavier chain that they show.
- None of its calls fails unless another call came first.
- The checkpoint stays on the public chain, and no forged refund goes out.
- Once nobody disturbs any more, the checkpoint catches up, with a spent
  budget to within `EDGE` blocks of the tip.

The `spv-vault` job of every pull request's checks plays forty of them, always
the same ones. The `first_world` option of the
[workflow](../../.github/workflows/zeno-checks.yml) plays others from the number
that it names on, in fifteen jobs: 1,500 worlds of the relayer, 1,000 of an
[owner's refund](#the-owners-refund) and 500 of each of the contract's random
tests. Each of the relayer's rules was broken once to see that they notice.

[`spv_vault_history.py`](../../tests/spv_vault_history.py) plays mainnet's own
blocks. The fixtures and the worlds run on regtest, where the difficulty never
changes, so the compiler leaves the rule for that out of their module. Here the
contract has mainnet's rules, takes 1,700 headers and starts at block 689,300,
with the pins that `checkpoint_pin.rs` derives from the real headers. The
relayer shows it the 22,300 blocks of the 150 days that followed, each at the
time in its header. In them the difficulty changes eleven times, at first by
−27.9 percent. The checkpoint follows to the end for 24 million gas a day, and
what the vault stores after each move is what the headers say: the block's
height, hash, bits and time, the start of its period, the chain work, the median
time past and the ancestors' times. The first 2,500 of these blocks also run
with an advance every 8 blocks and the first 400 with one for every block, so
that a checkpoint stops on both sides of a change. In a run over 2,000 blocks
Settlement takes no calls for 1,008 of them, a week, after which the checkpoint
catches up over chains of up to 1,060 headers, for 55 million gas in one call.
The first such run found that calls over more than 32 KB overwrote the
contract's constants, which no regtest test had reached. A second deployment has
the checkpoint depth of 576 blocks and the delay of an hour that
[Racing the delays](#racing-the-delays) prices. It follows the 22,300 blocks for
198 million gas a day, over chains of up to 639 headers and for up to 34 million
gas in one call. After a week without calls it is in step again 1.1 days later,
over chains of up to 1,643 headers and for up to 84 million gas in one call and
2.8 billion on the first day. The relayer has the budget of the
[page for operators](spv-operating.md#the-relayer), which has to last for that.
On 25 December 2026 it also lasted from height 959,144 up to that day's tip,
with 191 million gas a day, and 2.8 billion on the day after the week
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51752287118/job/159987736911)).
A week of blocks also runs with a second relayer. When neither knows of the
other, 25 calls take the place of 16, because nine come too late. When the
second one stands by for 60 Momentums, it makes none. The same job plays them
all. Seven rules for the difficulty in the contract and its verifier were
broken, and the run noticed each.

The headers are in the
[evidence archive](../../docs/evidence-history.md#permanent-evidence-archive).
[`mainnet_headers.py`](../../vault_evidence/mainnet_headers.py) fetched them
from public nodes and checked their links, work and targets. A deployment can do
the same with the blocks up to today before it pins its checkpoint: the
`mainnet_headers` option of the
[workflow](../../.github/workflows/zeno-checks.yml) fetches a stretch, derives
the pins and plays the rest.

[`check-relayer.sh`](check-relayer.sh) copies the relayer and the devnet flow
into the pinned devnet, type-checks them on its packages and runs the relayer's
tests, in the `spv-relayer` job of every pull request's checks. The flows of the
registrar-backed contract keep an older devnet and
[`stage-flows.sh`](stage-flows.sh).

[`spv-relayer-service.ts`](spv-relayer-service.ts) runs the relayer as its
own process. Its configuration file names:

- the Zenon node and gateway, the vault's contract ID and interface, and,
  optionally, the height of the vault's constant first checkpoint, 0 by
  default;
- the gateway beside an executor of the operator's own, if there is one;
- the relayer's key: a key file in the Zenon wallet's encrypted format, its
  password in a file or a systemd credential, the account index and the
  address that the index must derive;
- each Bitcoin node's RPC port and cookie file;
- the refresh interval, the pause between reads of the vault, at most two
  minutes, and the lag that raises an alert;
- where they are not the fixture's, the vault's parameters: its module's
  `MAX_HEADERS`, `CHECKPOINT_DEPTH`, `CHECKPOINT_DELAY` and `PROPOSAL_LIFE`;
- the plasma limit of its calls, their gas budget, at least 2 million and 53,000
  for each of those headers;
- the daily gas budget and the file that keeps it;
- the operator's alert command;
- and, optionally, the storage quota left, in bytes, below which it raises
  `storage`, a command for a sign of life with its interval, and for how many
  Momentums it leaves the calls that can wait to another relayer.

The service refuses a password file that its group or other users can read, a
credential that other users can read, a key file with weaker key derivation than
the SDK's default, a password that does not open it, an account with another
address, and a plasma limit that a checkpoint call over as many headers as the
vault takes could exceed, below 21.6 million for the fixture and 92.1 million
for 1,700 headers. (systemd lets the service's user read its credential through
an ACL, whose mask shows as the group's bits.) A configuration, key, interface
or budget state that it cannot start with ends it with exit status 78. With
`--check` it checks them and opens the key, without connecting to any node.

Each round reads the storage values that the decision takes: the checkpoint's
fields and hash, the best tip's hash and work, the bits of the proposals'
heights and each proposal's hash and Momentum. Until the first
`finalize_checkpoint` stores the checkpoint's fields, the round takes the
configured first checkpoint as the vault's, so the relayer of a vault whose
constant `CHECKPOINT` lies above the genesis block builds on that block, as
`spv_evidence.py --first-checkpoint` does. Each value is proven against the root
of one batch that Settlement records, the batch of the round's first read, so a
call that the executor includes between the reads cannot mix two states.

With an executor of the operator's own the round also reads that executor's
newest batch, which Settlement may not hold yet, and decides from it unless
Settlement's batches hold more inputs than that executor has run. (Two executors
can cut the same inputs into other batches, so the batches' numbers do not tell
which state is newer.) Its proofs are checked against its own root, and a batch
that it cuts again between the reads is read again. That executor and its
gateway are as much the operator's as the service and its Bitcoin nodes, so the
relayer trusts them as it trusts those. While either source is down it goes on
with the other. The alert `executor` also begins once that executor has stood
still for a third of the checkpoint delay although Settlement has taken more
inputs, since nothing else shows that while no batch is settled either. An
executor's configuration names a pillar, and the one beside a relayer must name
none that settles the domain's batches. It follows a batch that another pillar
settled over other inputs than its own, and cuts its later ones again, but halts
at one of the pillar that it names.

Where the domain keeps storage quotas, the round also reads the vault's quota at
that batch, bought and used, proven through the five leaves of its contract
view; a storage alert on a domain without quotas ends the service with 78. A
call that writes new storage past the quota fails, and the alert gives the
operator time to buy more first; until then the loop presents its chain alone.

A call counts once Settlement accepts it and either the operator's own executor
has run it or the gateway verifies its receipt for the vault, and the budget
also counts a call that reverts. After each round, before it reports the round,
the service replaces the budget's file in one rename. A restart, even after a
crash, therefore keeps every call that a reported round made. It hands each
alert to the alert command as one line of JSON on standard input, and kills a
command that takes more than a minute. An alert that the command does not take
stays in an outbox, in order, and the service tries it again before each round
and before it stops. A webhook that is down therefore delays the alerts but does
not fail the round, and the outbox keeps the last 100. While the machine or its
network is down no alert can go out at all. So the service can also run a
command after it has read the vault, at most once in an interval, that reports
to a monitor elsewhere, and that monitor alerts when the reports stop.

The service keeps running through failed rounds, finishes a call it has sent,
and stops between rounds on SIGTERM or SIGINT. It prints each round, call and
alert, and each alert that could not be delivered, as a line of JSON after a
marker. [`spv-relayer-service.test.ts`](spv-relayer-service.test.ts) checks the
configuration, the checkpoint read before and after the first finalization, the
key file with its password file or credential, `--check` and exit status 78, the
budget's file, the alert command with its timeout, and the outbox; the same two
runs check it.

A call of more than 8,192 bytes goes to Settlement in chunks. The service sends
the start, the chunks and the finalize one after another, pays the price of the
payload in ZNN with the finalize, and after a round that failed sends only the
chunks that Settlement does not hold yet; it keeps them for about eight hours.
Each block of 15 KiB needs about 1.1 million plasma at the lowest price, that of
514 fused QSR, and the plasma is back a Momentum later. So the relayer's account
needs ZNN for the price and fused QSR for at least one chunk, and each round
reads both. The administrator can raise the price, and `funds` shows that too.
The operator then sends ZNN to the account. Nothing but the service may extend
that account's chain, so the service receives payments itself while its ZNN is
short, each that pays for at least one call.

[`spv-account.ts`](spv-account.ts) publishes the blocks and sees that they land.
The SDK signs every block at the lowest price of plasma, and one that pays less
than the price of the moment stays out of every Momentum until the price falls.
A block therefore pays a quarter more than the node asks, or all that the
account has. If it no longer pays the price, or has missed two Momentums, the
program signs the same send again with more plasma, and the node's pool takes
the new version in place of the old one. It makes the next block only once a
Momentum holds this one, and after a restart it first sees to a call that the
run before left waiting. An account whose fused QSR would not do even at the
lowest price does the proof of work, which takes many minutes for a long call.
[`spv-account.test.ts`](spv-account.test.ts) checks all of this on an imitated
node.

[`spv_alert.py`](../../vault_evidence/spv_alert.py) is an alert command that
posts each alert to the operator's webhook as JSON. It adds the
configuration's source and a one-line `text`, which a chat webhook can show
as it is. Its token comes from a systemd credential or a file and goes in a
bearer header. The URL must use HTTPS except on the loopback interface, and
the command follows no redirect and uses no proxy, so the token goes to the
configured host alone. It tries three times, one and then two seconds
apart, after a network error, a timeout, 429 or 5xx, and gives up at once on
any other answer. A configuration, token or input that it cannot use ends it
with 78. [`test_spv_alert.py`](../../tests/test_spv_alert.py) checks it
against a loopback HTTP server, with a redirect that urllib's own handler
would follow with the token.

[`spv-relayer@.service`](spv-relayer@.service) is a systemd template unit
for the service, with one instance for each vault. `spv-relayer@NAME.service`
reads `/etc/spv-relayer/NAME/relayer.json`, loads its key's password from
`/etc/spv-relayer/NAME/password.cred` and keeps the budget's state in
`/var/lib/spv-relayer/NAME`, which no other instance can write. Each
instance needs an account of its own: two instances that sign from one
account would race for its account chain. systemd restarts an instance 30
seconds after a crash, or after a start that could not reach its nodes, but
not after exit status 78, and gives up after five starts in ten minutes. A
stop sends SIGTERM to the service alone, which lets the round in progress
finish with its own child processes; the unit waits up to 15 minutes for it.
The key's password is on disk only as a credential that `systemd-creds`
encrypted with the host's key and, where the machine has one, its TPM. For
each start systemd decrypts it into a directory in memory that only the
instance can read, and the service reads it there when its key names
`passwordCredential`. The webhook's token is a credential too,
`alert-token`, which every instance loads from the same file and the alert
command reads from the same directory. The unit runs the service as its own
user, with the file system read-only apart from the instance's state, no
capabilities and a system call filter. The relayer's own alerts stop with
its service. When an instance fails and systemd will not restart it, after
exit status 78 or after five starts in ten minutes, `OnFailure=` starts
[`spv-relayer-failure@NAME.service`](spv-relayer-failure@.service), the
instance's own, so two instances that fail together both alert. It runs
`spv_alert.py --unit-failed`, which builds the alert from the variables that
systemd sets for it and posts it to the instance's webhook with the same
token. With systemd's default `RestartMode=normal`, a failure that systemd
restarts also starts it, so the unit sets `RestartMode=direct`.
[`tests/test_spv_relayer_unit.py`](../../tests/test_spv_relayer_unit.py)
checks the units against the service and the alert command: the exit status
that systemd does not restart, the stop signal, kill mode and timeout, the
credentials, each instance's own configuration, credential and state, and
the failure unit's trigger, command, timeout and sandbox. In the devnet run
below the first instance takes over the checkpoint from step 6, from its
own account, with a one-block refresh interval and a budget of 25 million
gas a day, and a second instance relays a second vault at the same time.

### The owner's deposit

[`spv-deposit.ts`](spv-deposit.ts) hands a deposit over for its owner. The owner
locks bitcoin in an output that the release's cooperative key can spend, or the
owner's refund key after the CSV delay. A second output of the same transaction
commits to the deposit's terms. The program derives both outputs from the terms
in its configuration and prints them as Bitcoin Core's `send` takes them. It
signs nothing on Bitcoin and never sees the refund key's secret. Once the
owner's wallet has made the transaction, and the configuration names its txid,
the program proves it to the vault and pays the admission's fee. The deposit
itself goes out last, once the bitcoin has as many confirmations as the owner
asks for.

Before the owner pays anything the program checks what the owner relies on. The
contract must hold the module whose hash the configuration names, proven against
a batch's root, under the immutable policy. The vault's checkpoint and best tip
must lie on the owner's node's chain. And the checkpoint must not lie more than
the depth and two full moves below the node's tip, since then no relayer can be
at work. The same has to hold before the deposit goes out. A transaction that
does not pay the output and commit to these terms ends the program, because no
vault call can admit it, and the owner takes the bitcoin back.

An admission above a deep checkpoint takes more than one send, and Settlement
takes no deposit with a call in chunks. The program then pays the fee ahead with
`prepay_admission`. It also waits while the vault has less storage quota left
than the deposit's 848 bytes.

The program shares its loop, its configuration's common parts and its start with
the refund's, in [`spv-owner.ts`](spv-owner.ts). Neither keeps any state of its
own. Each step follows from the vault's proven state and the owner's Bitcoin
node, so both can be stopped at any time and started again.
[`spv-client.ts`](spv-client.ts) holds what they share with the relayer's
service: the key, reads that are proven against one batch's root, and calls with
their receipts, in chunks where they are longer than one send, and at the price
of the moment. [`spv_deposit.py`](../../vault_evidence/spv_deposit.py) decides
each step, and [`taproot.py`](../../vault_evidence/taproot.py) derives the
output.

[`test_spv_deposit.py`](../../tests/test_spv_deposit.py) checks each step on
Bitcoin Core's blocks. The output and the commitment have to equal the ones that
Core mined for the contract's tests. In
[`regtest_spv_deposit.py`](../../tests/regtest_spv_deposit.py) a Bitcoin Core
wallet pays what the program asks for, and the refund key alone takes the
bitcoin back once the CSV delay has passed. The random worlds of the refund play
the program against the contract.

### The owner's refund

[`spv-refund.ts`](spv-refund.ts) gets a deposit back for its owner, who has
taken the bitcoin back with a CSV refund. It records the refund, claims it,
waits out the delivery delay and has the vault pay the deposit out. If a heavier
chain moves the refund to another block, or confirms another refund of the same
output, the program puts the record on hold, proves the refund again and claims
again. It also claims again if a claim has run out, as one does during a long
pause. It ends with exit status 0 once the vault has paid, and the domain's
executor then sends the deposit to the owner's account.

Its configuration names the Zenon node and gateway, the vault, the owner's key
file, a Bitcoin node, the deposit's Bitcoin output and the txid of every refund
that the owner has signed for it. Any Bitcoin node knows that there is no refund
yet as long as the deposit's output is unspent, and finds the refund as long as
the refund's own output is. Once the owner has spent that too, the node needs a
transaction index, or is asked for each block's transactions from the tip down
to the refund's block.

[`spv_refund.py`](../../vault_evidence/spv_refund.py) decides each step. It
names a call only if the vault takes it in the state that it was given. Above
the checkpoint a refund needs its confirmations and their work within the
headers that one call carries, and the node's chain has to pass the vault's fork
choice. A delivery also waits for the claim's delay, after a move of the
checkpoint and after a reorganization, and until the vault's best tip lies on
the node's chain, which the standing relayer sees to. Below the checkpoint none
of that matters, and the program proves the refund through header links. A call
that fails has therefore lost a race, and the program does not send it again
before something has changed.

[`test_spv_refund.py`](../../tests/test_spv_refund.py) checks each step on
Bitcoin Core's blocks, where the evidence has to equal the contract tests'
arguments byte for byte. [`spv-owner.test.ts`](spv-owner.test.ts) checks the
loop with scripted reads.
[`spv_refund_world.py`](../../tests/spv_refund_world.py) plays the decisions of
both programs against the contract in the random worlds of the relayer, which
runs beside them. In half of the worlds the owner first hands the deposit over.
The public chain comes to hold the refund. The miner's branch may hold it in
another block, or another refund of the deposit, and strangers take every step
with it that is open to anyone. The owner's node lags and fails, and Settlement
pauses. The deposit goes out only for the block that the public chain holds, no
call of the owner fails unless something changed before it landed, and once the
others stop the owner is paid. The `spv-vault` job plays twenty of these worlds,
always the same ones, and `first_world` plays others.

### Devnet run

The [`spv-devnet.yml`](../../.github/workflows/spv-devnet.yml) workflow runs the
vault on an isolated Zeno devnet, with no registrar. It builds the vault and
runs its executor tests with `check.sh`, and stages the flow with
`check-relayer.sh`. [`run-spv-devnet.sh`](run-spv-devnet.sh) then starts the
devnet and runs [`spv-devnet.ts`](spv-devnet.ts). Until 23 December 2026 a mode
of the release workflow ran the flow on the older devnet of the
[recorded handoff](README.md#recorded-handoff).

1. The flow deploys the immutable vault and reads, through `context`, the
   chain ID that the admission commitment binds with the contract ID. It
   checks that the executor derived the contract ID from the same chain ID.
   The deployment's batch reaches Settlement about four minutes after its
   pending receipt, so the flow waits for that receipt and then gives it
   twice the devnet's 300 seconds to reach the latest batch.
2. The `main` stage mines the funding and the CSV refund on Bitcoin Core for
   that chain ID, the vault's contract ID and the devnet account that deposits.
   One block after the funding it mines another output of the vault, for another
   account.
3. Before each call, the flow reads the vault's checkpoint from its state
   through the gateway, proven against the batch root that Settlement records,
   and `spv_evidence.py --checkpoint` builds the evidence from the node. The
   first advance proposes block 48. A second proposal on the same chain and a
   finalization right away revert; the flow reads the proposal's Momentum from
   the vault's proven state, waits 30 Momentums past it and finalizes block 48.
   The finalization reads the proposal's height and hash from the vault's proven
   state, and `answer_proposal` checks that the node's chain holds it. The
   relayer admits the funding, paying the admission fee; its admission for
   another account reverts first, and the vault returns that fee through the
   outbox. The depositor registers the ZNN deposit, authorizes the payout and
   records the refund. The other output's owner uses the
   [program for a deposit](#the-owners-deposit), as a process of its own.
   Without a txid it ends with what a wallet would have to pay, which has to be
   what Core has mined. With the txid it admits the output, registers the
   deposit and ends with 0.
4. The `fork` stage makes Core's heavier branch active. The relayer holds the
   anchor and re-anchors the refund at 109. The other deposit's refund is in the
   fork's block 110, and its owner's [second program](#the-owners-refund) takes
   it from here on, as a process of its own. The flow kills the program once it
   has claimed and starts it again. For the first deposit the depositor claims
   by hand. The flow reads the claim's Momentum from the vault's proven state,
   checks that an approval right away reverts, and the relayer proposes block 96
   on the fork. The flow waits until the Zenon chain is 60 Momentums past the
   claim, which also covers the proposal's delay, and the relayer approves the
   delivery with evidence from block 48. During that wait the flow deploys the
   same module as a second vault, buys it 4,096 bytes of storage quota instead
   of the first vault's 16,384, and starts the second instance of the relayer's
   unit for it, as step 6 describes.
5. The flow relays and releases the withdrawal, then receives it on L1. The
   other depositor's program ends with 0 meanwhile, and the domain's executor
   sends that deposit to its account.
6. The [standing relayer](#standing-relayer) takes over the checkpoint as its
   own process under systemd, as the instance `spv-relayer@first.service`, from
   a devnet account of its own with 5,000 fused QSR and 5 ZNN, which the
   instance receives when it starts. Before step 2 the flow set up two
   instances. It installed `spv-relayer@.service` with a drop-in for every
   instance that runs it as the flow's user from the devnet's checkout, with its
   files in a directory of its own in the flow's work directory, which only it
   can write. The drop-in's `ExecStopPost` records how each run ended: systemd
   unloads an inactive unit, and with it its last exit. Each instance's key is
   in an encrypted key file with a random password, which `systemd-creds`
   encrypted with the host's key into the instance's own credential file; the
   flow wrote the passwords nowhere else. The flow serves the operator's webhook
   on the loopback interface. It checks the token, a credential that both
   instances share, and answers its first request with 503. Each instance's
   alert command and failure unit post to it with a source of their own. Each
   instance alerts while its vault has fewer than 8,640 bytes of storage quota
   left, 30 days of the checkpoint hashes that a vault keeps. The transient
   check from the unit's comment and the first instance with `--check` both
   opened the key. With the second instance's address the first instance ended
   with 78 and stayed failed, without a restart, and its failure unit's alert
   reached the webhook on its second attempt. The second instance,
   `spv-relayer@second.service`, signs from another account and relays the
   second vault from step 4 with Core alone, moving its checkpoint only by 48
   blocks at a time. From the second vault's genesis checkpoint it proposes
   block 48 and finalizes it after the delay, then does the same with block 96.
   A further move would be shorter than 48 blocks, so it finds nothing to submit
   while the first instance runs. Its vault has less quota left than its alert
   asks for, and its account no ZNN, so it raises `storage` and `funds` in its
   first round. The first instance's nodes are the flow's Bitcoin Core and a
   port with nothing behind it, which stands for a node that is down. The
   proposal of block 96 has waited for more than 60 Momentums by then, so the
   instance's first finalization only starts a second delay, and its next one
   stores block 96 and keeps block 48. It then advances to the fork's tip again.
   While that proposal waits out its delay, the flow kills the instance with
   SIGKILL. systemd restarts it 30 seconds later with the same configuration,
   and does not start the failure unit. The second run finds the proposal in the
   vault's state and, after the delay, finalizes block 113. The `extend` stage
   mines block 121, and the relayer advances one block and finalizes block 114,
   which drops block 113. Neither block is the full move of 48 blocks, so the
   relayer reads the node in every round while each waits, and finds nothing to
   propose beside it. Its next round finds nothing to submit, and the flow stops
   it. The flow then buys 16,384 more bytes of quota for the second vault and
   sends 5 ZNN to the second instance's account. The instance receives them, and
   both of its alerts clear. The flow stops the second instance and reads from
   the second vault's proven state that its checkpoint is block 96 and that it
   holds the same blocks 48 and 96 as the first vault. Proven reads of
   `checkpoint_hashes` check each step, and proven reads of each vault's
   contract view check the quota that the rounds report.
7. The `private` stage invalidates block 115 and mines eight blocks above
   block 114 on a third branch, one more than the public chain holds. The
   depositor's account, standing in for the miner, proposes its block 115.
   The `public` stage then makes the public chain active and mines two more
   blocks on it, to 123. The flow starts the first instance again for a
   third run, with the same nodes. Its first round finds that Core's chain does not
   hold the proposed block and is heavier than the private tip that the
   vault saw, so it presents that chain. It replaces the proposal with
   public block 116 and restarts the delay, and the flow stops it. After the
   delay, a finalization with the private branch reverts. A fourth run, with
   Core alone, finalizes block 116, which drops block 114, and its next
   round finds nothing to submit.
8. The `private` stage mines eight blocks above block 116, one more than the
   public chain holds, and the depositor's account proposes private block 117.
   Settlement's administrator, a devnet account, pauses the domain's submissions
   at once. The `public` stage extends the public chain to 126, and Settlement
   refuses a call that presents it. Once the proposal is 60 Momentums old, the
   administrator lifts the pause, and the depositor's account finalizes first.
   That call succeeds and moves nothing: the checkpoint stays at block 116 and
   the call's Momentum starts a second delay. The flow then starts the first
   instance for a fifth run. It presents the public chain, which replaces the
   private block with public block 119, and finalizes that block after its
   delay.
9. The flow starts a second executor with its own gateway, as an operator would
   beside its relayer. The pillar that it names has no executor in the domain's
   set, so it runs every input and settles nothing. Then the flow stops the
   domain's executor and its gateway. The `private` stage mines eight blocks
   above block 119, and the depositor's account proposes private block 120,
   which Settlement takes although no batch follows. The `public` stage extends
   the public chain to 129. The first instance, started for a sixth run with the
   second executor's gateway, sees the proposal, replaces it with public block
   122 and finalizes that block after its delay. The newest batch in Settlement
   is still the one from before. The flow starts the domain's executor and
   gateway again. The executor settles the same calls with the same results, and
   the second executor, which had cut its own batches of them, follows it.
10. The `extend` stage mines 360 more blocks, up to 489, and the flow starts the
    first instance for a seventh run, which reads both executors again. It
    presents the 367 headers above block 122 in one call, whose 16 KB go to
    Settlement in two chunks, and proposes block 170. The instance's account
    pays 0.16 ZNN for the payload. Meanwhile three other accounts fill three
    quarters of every Momentum with blocks of 15 KiB, which has pushed the price
    of plasma above one and a half times the lowest one before the instance
    starts. They pay it too, and pause while it is above three times the lowest
    one.

The flow then requires that:

- the other depositor's program recorded its refund, claimed it and had it paid
  out for the fork's block 110, in two runs, the first of which the flow killed,
  and the deposit reached its account;
- the first instance's account made thirteen calls, and each succeeded;
- the killed run left its three calls in the budget's file;
- systemd restarted the first instance once, after the kill;
- the first instance ended nine times, as `ExecStopPost` recorded: the check
  with exit status 0, the refused start with 78, the killed run with SIGKILL,
  and six runs that the flow stopped, each with exit status 0;
- the budget's file, kept across the seven runs and the crash, holds each call's
  gas once, and the total before the last call is below the budget;
- each run started with the calls of the runs before it;
- the down node raised one alert in each of the first three runs, and the
  webhook received all three on their first attempt;
- every request to the webhook carried the token, the failure unit's alert
  was the only one after the refused start, and no alert waited in the
  outbox;
- the sixth run raised `gateway` at once and `unsettled` once an input had
  waited for a batch for 30 Momentums, and no other round of the last four runs
  raised an alert;
- while the domain's executor was down, Settlement held no new batch, and once
  it was back, the vault's checkpoint was block 122 and the second executor held
  Settlement's batches;
- the vault's best tip after the seventh run is block 489, and the first
  instance's account spent no ZNN but the price of that run's payload;
- the block that finished that payload paid more than one and a half times the
  lowest price of plasma;
- the second instance's account made four calls for the second vault, an
  advance and a finalization of block 48 and then of block 96, each
  succeeded, and its budget's file holds their gas;
- the second instance ran once and ended once with exit status 0 when the
  flow stopped it;
- the second instance raised `storage` and `funds` in its first round and
  cleared both once the flow had bought the quota and sent the ZNN, the webhook
  received the four alerts on their first attempt with the second instance's
  source, and every round before the purchase reported less quota left than the
  alert's limit, and every round after it more;
- every round of the first instance reported at least the alert's limit;
- each instance gave a sign of life about once a minute while it ran;
- the second vault's checkpoint is block 96, and it holds the same hashes
  at 48 and 96 as the first vault;
- and no file in either instance's directory holds a password or the token.

Seven calls must revert:

- a second proposal on the chain that holds the first (abort 27,
  `CheckpointPending`);
- a finalization before the delay has passed (abort 28,
  `CheckpointTooEarly`);
- an admission for another account (abort 1, `FundingMismatch`);
- a re-anchor with evidence from the lighter branch (abort 1, `StaleChain`);
- a finalization with the private branch after the public chain replaced
  its proposal (abort 1, `StaleChain`);
- a delivery before the delay has passed (abort 26, `DeliveryTooEarly`);
- a second delivery (abort 24, `RefundDeliveryExists`).

The flow's receipt records every call, each round of both instances, the owner's
programs and the services. [`spv-devnet-runs.md`](spv-devnet-runs.md) describes
it and every run of the flow. The latest, at `a9e6f33`, passed in 115 minutes,
and the table gives its gas for each call.
[Devnet run at `a9e6f33`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51504938421/job/159172264974)

| Call on the devnet | Evidence | Gas |
| --- | ---: | ---: |
| `context` | 0 B | 463,935 |
| `advance_checkpoint`, 114 headers | 5,018 B | 6,777,419 |
| `advance_checkpoint` again on the same chain, reverted | 5,018 B | 6,515,530 |
| `finalize_checkpoint` before the delay, reverted | 5,018 B | 551,745 |
| `finalize_checkpoint`, 114 headers | 5,018 B | 6,827,334 |
| `admit_funding` for another account, reverted | 3,306 B | 4,386,253 |
| `admit_funding`, 66 headers | 3,306 B | 4,945,402 |
| `register`, with the ZNN deposit | 0 B | 783,996 |
| `authorize` | 0 B | 875,238 |
| `record_bitcoin_refund`, 66 headers | 3,391 B | 5,045,843 |
| `hold_bitcoin_refund`, 72 headers | 3,170 B | 4,849,548 |
| `reanchor_bitcoin_refund` from the lighter branch, reverted | 3,220 B | 4,223,609 |
| `reanchor_bitcoin_refund`, 72 headers | 3,484 B | 4,964,917 |
| `claim_refund` | 0 B | 927,178 |
| `approve_refund_delivery` before the delay, reverted | 3,484 B | 631,019 |
| `advance_checkpoint` to the fork's tip, 72 headers | 3,170 B | 4,544,507 |
| `approve_refund_delivery`, 72 headers | 3,484 B | 5,332,420 |
| A second `approve_refund_delivery`, reverted | 3,484 B | 533,351 |
| `finalize_checkpoint` of an old proposal, which starts a second delay, 72 headers | 3,170 B | 4,512,861 |
| `finalize_checkpoint` to the fork's tip, 72 headers | 3,170 B | 4,728,899 |
| `advance_checkpoint` again to the fork's tip, 24 headers | 1,058 B | 2,120,507 |
| `finalize_checkpoint`, 24 headers | 1,058 B | 2,286,857 |
| `advance_checkpoint` by one block, 8 headers | 354 B | 1,340,384 |
| `finalize_checkpoint` by one block, 8 headers | 354 B | 1,493,494 |
| `advance_checkpoint` on the private branch, 8 headers | 354 B | 1,370,411 |
| `advance_checkpoint` with the public chain, replacing it, 9 headers | 398 B | 1,517,993 |
| `finalize_checkpoint` with the private branch, reverted | 354 B | 1,240,629 |
| `finalize_checkpoint` of public block 116, 9 headers | 398 B | 1,544,129 |
| `advance_checkpoint` on a private branch just before the pause, 8 headers | 354 B | 1,370,411 |
| `finalize_checkpoint` with it after the pause, which starts a second delay, 8 headers | 354 B | 1,280,861 |
| `advance_checkpoint` with the public chain after the pause, 10 headers | 442 B | 1,568,701 |
| `finalize_checkpoint` of public block 119, 10 headers | 442 B | 1,594,764 |
| `advance_checkpoint` with the public chain during the outage, 10 headers | 442 B | 1,568,701 |
| `finalize_checkpoint` of public block 122, 10 headers | 442 B | 1,594,764 |
| `advance_checkpoint` in two chunks, 367 headers | 16,150 B | 19,547,512 |
| `admit_funding` by the other depositor's program, 66 headers | 3,306 B | 4,945,402 |
| `register` by it | 0 B | 783,996 |
| `record_bitcoin_refund` by its second program, 72 headers | 3,655 B | 5,348,840 |
| `claim_refund` by it | 0 B | 927,178 |
| `approve_refund_delivery` by it, 72 headers | 3,484 B | 5,332,420 |
| `advance_checkpoint` of block 48 for the second vault, 120 headers | 5,282 B | 7,080,419 |
| `finalize_checkpoint` of block 48 for the second vault, 120 headers | 5,282 B | 7,130,334 |

A reverted call still costs its caller the gas spent until the check that
failed. Evidence for the wrong account or from a lighter branch fails after the
headers are checked, so it cost 89 and 85 percent of the valid call, and a
repeated proposal 96 percent. A finalization with the private branch fails at
fork choice once the vault finds that the branch does not hold the proposed
block, after its headers, at 80 percent of the public one. An early delivery or
finalization fails before the evidence is read, at 12 and 8 percent.

## Open items

- The checkpoint hashes kept at multiples of 48 still use about 105 KB of
  storage quota a year, since the executor counts 64 bytes per leaf plus its
  value, and every vault adds its own leaves. Once the purchased quota runs out,
  every call that writes new storage fails until someone buys more. The standing
  relayer reads each vault's proven quota in every round and alerts its operator
  below a limit of their choice, but someone must still buy the quota.
  Admissions draw on the same quota, so each one pays `ADMISSION_FEE`, one ZNN
  in the fixture, for its eight leaves' 704 bytes. Without the fee, anyone could
  admit a real funding transaction that pays the smallest standard output to a
  key of their own, with the commitment, for only the transaction's fee and the
  call's gas, and spend the output back later. A deployment sets the fee at
  least at its domain's state price for those bytes, so that using up a vault's
  quota costs at least what buying it back does; the immutable fee cannot follow
  a later change of that price. A vault whose quota runs out still follows the
  public chain: a presentation writes no net new storage, even where it proposes
  the full move, which takes the reserve, and the standing relayer presents the
  chain alone when the quota cannot hold a call whose evidence presents a
  heavier chain, as an answer's does unless the node's chain is heavier only
  beyond the edge of a call. A caller who buys quota for its own calls therefore
  still cannot deliver from a private branch. The checkpoint stops at the first
  finalization that keeps the hash of a multiple of 48, which needs 96 new
  bytes, and an honest owner's record, claim and delivery write new leaves too,
  so the owner must then buy quota for them.
- A reorganization of the best tip makes every recent delivery of every
  vault in the contract wait `DELIVERY_DELAY`, whichever blocks it replaced.
  A natural reorganization at the tip, which Bitcoin sees a few times a
  month, therefore delays the recent deliveries for about ten minutes at
  the fixture's delay, and longer at a mainnet one. Deliveries from blocks
  below the checkpoint do not wait. Limiting the wait to claims anchored
  above the fork would need the fork's height, which the vault does not
  keep.
- `check_csv_refund` takes a refund with one input and one output, so a
  refund cannot add an input that pays its fee or a P2A anchor. Its fee can
  still rise by replacement, since the depositor's key alone signs it, or
  through a child that spends its one output, but a small vault pays the
  whole fee from its own value.
- Every proof carries its block's coinbase, which fixes the tree's depth (see
  [Inclusion](#inclusion)). Next to a 48-header final link, one send leaves a
  witness proof room for a coinbase of about 3.2 KB in a 13-level block and
  3,128 bytes in a 14-level one. A replacement also carries the anchor revision,
  so its limit is eight bytes lower. A final re-anchor or delivery carries an
  eight-byte argument too, but its txid proof has no reserved value and carries
  the refund without its witness, so its limit is 3,291 bytes. A longer proof
  goes in chunks, with a coinbase of up to 65,535 bytes, the most that its
  length field names. A test in
  [`final_chain.rs`](vault-spv/tests/final_chain.rs) mines a 14-level block of
  8,193 transactions whose coinbase pays 90 outputs, and proves its refund
  through a 48-header link with both sizes. A refund in a block with a still
  longer coinbase cannot be proven, so its deposit stays in custody. The miner
  of that block can cause this on purpose, for the fees of about a fifteenth of
  the block, and gains nothing of the deposit by it. Hashing the coinbase from a
  SHA-256 midstate would carry only its end, but the proof must still show that
  it is a coinbase and that the commitment is one of its outputs.

  [`sample.py`](coinbase-sample/sample.py) measured the coinbases on mainnet. It
  read every fourth block of the 2,016 up to height 979,560 from mempool.space
  and checked each header and coinbase against their hashes
  ([`sample.json`](coinbase-sample/sample.json)). The median stripped coinbase
  was 401 bytes, the 99th percentile 1,013 bytes and the largest 1,878 bytes.
  All six above 1,000 bytes came from OCEAN, which pays its miners from the
  coinbase. Every one of them leaves a final proof with a 48-header link within
  one send. Eleven blocks had 14 levels, where a 64-header link would leave room
  for only 1,848 bytes.

  On 26 December 2026 the same script read OCEAN's last 200 blocks up to height
  981,463, some three percent of all blocks in that time
  ([`ocean-sample.json`](coinbase-sample/ocean-sample.json)). Their median
  stripped coinbase was 750 bytes, the 99th percentile 2,223 bytes and the
  largest 2,379 bytes. These too leave a final proof with a 48-header link
  within one send.
- A private branch at the edge of a call. A finalization need not pass fork
  choice, so a tie at the edge, `MAX_HEADERS` above the checkpoint, holds the
  checkpoint back only while the public chain's waiting proposal waits out its
  delay. A branch that forks below the full move and reaches the edge first
  still takes the checkpoint, even beside shorter proposals that it holds whose
  delays end with its own or within the relayers' reaction time before it, since
  a finalization takes the highest proposal whose delay has passed. It needs
  `MAX_HEADERS` - 47 private blocks, 1,653 at 1,700 headers and 323 in the
  fixture. Unless it outweighs the public chain, which takes more work than all
  others, the public chain must reach the edge as well, so the checkpoint must
  stay where it is meanwhile. A miner can hold it there only by outweighing the
  public chain once within every checkpoint delay, or while every relayer stalls
  or Settlement takes no inputs, for weeks at 1,700 headers
  ([What remains trusted](#what-remains-trusted)). Until 23 December 2026 a call
  held 185 headers, and a day was enough at depth 7 and a few hours at depth
  160. A relayer whose gas budget is spent still moves the checkpoint once its
  node's tip lies `EDGE` blocks above it. A forged retarget makes blocks at most
  four times harder, for as much more work each, so a branch that ends below the
  edge can outweigh the public chain's part of a call with fewer blocks but not
  with less work.
- Mainnet itself. The vault's calls need the gas of an attested domain, and
  Zeno's specification allows such domains on test networks only. On a
  [domain with validity proofs](#a-domain-with-validity-proofs) about a dozen
  headers would fit a call. A
  [vault that holds a light client](#a-vault-that-holds-a-light-client) fits
  there, at the starting values of a gas table that is not final. It is a
  prototype that has run on the devnet. The same client in the domain's
  [runtime](light-client/README.md) would cost less, but it is no part of Zeno.
- Mainnet parameters, priced under [Mainnet parameters](#mainnet-parameters):
  the checkpoint depth `D`, the relayers' refresh interval, the confirmation
  depths, and the delivery and checkpoint delays. With the two-step advance,
  capturing the checkpoint needs a private branch that stays as heavy as the
  public chain for the whole checkpoint delay, so the delay must cover the
  relayers' response time. [Racing the delays](#racing-the-delays) prices a
  capture by a 45 percent pool with a one-hour delay at about 1,200 BTC at depth
  144, 6,600 BTC at 288, 31,000 BTC at 432 and 140,000 BTC at 576. The value
  that depends on one checkpoint must stay below the price for the largest share
  it guards against, unless another defense joins the delays. A deployment also
  has to weigh its users' costs: until the checkpoint passes a block, every
  proof of it carries the depth's headers, about 30 million gas and 26 KB at
  depth 576.
- Delays that end while nobody can answer
  ([What remains trusted](#what-remains-trusted)). A second delay and a new
  claim cover a long pause. A pause that ends between a delay and its limit, 30
  to 60 and 60 to 120 Momentums in the fixture, still leaves the decision to the
  first call. Both delays must also be longer than the domain's fallback delay
  and the relayers' reaction together. The first part of that falls away for a
  relayer whose operator runs an executor of its own. A crowd that pushes the
  price of plasma up keeps a relayer out only while it has more fused QSR than
  the relayer.
- A freshness bound against a stale view. The delivery delay is in place, but
  its tests need the harness patches until
  [Zeno-L2/zeno-executor#3](https://github.com/Zeno-L2/zeno-executor/issues/3)
  or an equivalent change lands upstream.
- A larger payload in the contract SDK. Settlement and the executor take calls
  in chunks, but the pinned SDK gives a contract room for 8,192 bytes only and a
  stack that no more than 32 KB may overwrite, and the test server refuses
  longer calls. The build patches all three until the SDK lets a contract
  choose.
- Running the [standing relayer](#standing-relayer) in production. On the
  devnet it runs as its own process under systemd, which restarted it after
  a crash, from its own account, and two instances of its template unit
  relayed two vaults at the same time. Its key is in an encrypted key file
  whose password is on disk only as an encrypted credential. It keeps a
  budget across restarts and posts its alerts, and the failure unit's, to a
  webhook. The credentials protect the password and the webhook's token on
  disk and in copies of the relayer's files; root on the running machine can
  still decrypt them. Production also needs a webhook that reaches a person
  at any hour and a run on a public network. Moving each vault's checkpoint
  in 48-block steps costs about 23 million gas a day at the fixture's depth and
  about 200 million at depth 576, and the relayer must
  answer, within the checkpoint delay, any proposal that the public chain
  does not hold. It answers even once its budget is spent, and then also
  moves a checkpoint that lags `EDGE` blocks behind its node's tip.
