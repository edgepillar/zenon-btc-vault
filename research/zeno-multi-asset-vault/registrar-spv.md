# Bitcoin SPV in place of the vault registrar

The [multi-asset vault](contract/src/lib.rs) accepts every Bitcoin fact from
one `REGISTRAR` account. Funding admission, refund recording, refund
re-anchoring and refund delivery all rest on the registrar's own Bitcoin
checks. This note designs a contract version that checks the same facts from
Bitcoin evidence. It also records a prototype verifier, its tests, the gas it
costs on the pinned Zeno executor, and a vault contract that uses it.

The deployed WASM is immutable and pinned by archived evidence, so the design
targets a new contract version. Nothing here changes the existing contract,
its module or its evidence.

| Part | Path |
| --- | --- |
| Allocation-free verifier | [`vault-spv`](vault-spv/src/lib.rs) |
| Verifier tests | [`vault-spv/tests`](vault-spv/tests) |
| Gas probe contract | [`vault-spv-probe`](vault-spv-probe/src/lib.rs) |
| Measurement script | [`vault-spv-probe/measure.sh`](vault-spv-probe/measure.sh) |
| SPV-checked vault | [`contract-spv`](contract-spv/src/lib.rs) |
| Vault build and test script | [`contract-spv/check.sh`](contract-spv/check.sh) |
| Devnet flow and its receipt | [`spv-devnet.ts`](spv-devnet.ts), [`spv-devnet-receipt.json`](spv-devnet-receipt.json) |
| Mainnet coinbase sample | [`coinbase-sample/sample.py`](coinbase-sample/sample.py), [`sample.json`](coinbase-sample/sample.json) |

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
| `finalize_checkpoint` (SPV-checked vault) | Headers from the checkpoint that hold the proposed block; a tip that passes fork choice becomes the best tip | The proposal is `CHECKPOINT_DELAY` Momentums old | None | None | Checkpoint record and hashes; the best tip when it passes fork choice |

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

A record that does not belong at its place rebuilds another header, whose
hash misses the target or is not the block that the record came from, so a
record carries nothing that a forger could not mine anyway. The verifier
keeps each derived hash in a `ChainHashes` buffer that the contract holds
on its stack for the call; inside the chain, the hashes overflowed the
module's 32 KiB stack when the chain moved. Final links below the
checkpoint keep whole 80-byte headers: the verifier applies no difficulty
rule to them, and the lowest header's parent lies outside the link.

The verifier does not check version floors, the testnet and signet rules,
or each header's time against its own parent's median time past, only
against the checkpoint's. It bounds each header's time on both sides.
`check_time` refuses a header whose time is more than two hours after a
clock that its caller passes, as Bitcoin Core refuses a block that far
ahead of its own clock, and one whose time is not after a floor that its
caller keeps. The SPV-checked vault passes the Momentum's time and, as the
floor, the checkpoint's median time past; the probe checks no time. Without
the clock, a forger who mines the last block of a period can set its time
freely and make the next target up to four times easier. With it, that time
can run at most two hours past the Momentum that presents it. The next
target then eases only by the time that the forger waits before presenting
its branch, about 7 percent a day, while the branch must stay above the
checkpoint and heavier than the best tip. The full factor of four would
take six weeks. Without the floor, an early time on the period's last block
makes the next target up to four times harder. Harder blocks carry more
work per header, and a payload holds a fixed number of headers, so such a
branch could outweigh the public chain's part of a payload with far fewer
blocks. Bitcoin requires each block's time to exceed the median time past
of its parent, the median of the parent's time and its ten ancestors',
which never falls along a chain, so every block above the checkpoint is
later than the checkpoint's own median time past. The vault keeps the times
of the checkpoint's nine nearest ancestors, so each finalization derives
the new checkpoint's exact median time past from them and the headers it
presents, however few blocks it moves; a move of at least one block never
needs the tenth. The regtest genesis block's time stands for its missing
ancestors, which can only lower the median; a mainnet deployment pins the
real times of its checkpoint's ancestors and their median time past, and a
floor above the true median time past would refuse honest blocks for good.
`CheckpointPin::derive` takes them, with the checkpoint's hash, bits, time
and period start time, from the headers that reach back to the checkpoint's
period start and tenth ancestor, each linked to the one before, given the
checkpoint's height and cumulative work as a node reports them. A
deployment's test can then check its pins against the real headers, as the
fixture's test checks the genesis block's. A period that ends above the
checkpoint can then end early only by the time from the checkpoint's median
time past to its last block, at most about 189 blocks of the period's
2,016, so at a steady block rate the next target becomes at most about 10
percent harder. The first block's time counts only 2,016 blocks later,
below any checkpoint that a payload reaches. The limit trusts the
Momentum's time. A Momentum more than two hours behind the Bitcoin
network's clock refuses a block that Bitcoin nodes accepted until a later
Momentum catches up, and one ahead of it loosens the limit by as much. The
vault also asks each call's depth for the work of its confirmations at the
checkpoint's difficulty (`depth_at_checkpoint`). Blocks that a retarget
above the checkpoint made easier, whether by a forger's wait or because
hashrate fell, then confirm a call only with the work of as many blocks at
the checkpoint's target. After a real drop a call waits for more blocks
until the checkpoint passes the retarget: ten instead of seven for a refund
after the 27.9 percent drop of 3 July 2021. The regtest probe asks for no
minimum work.

The pinned SDK caps a call payload at 8,192 bytes, which holds at most 185
compact headers after the method selector and the length prefixes, and
fewer next to a proof; with whole headers it held 102. Next to a mainnet
witness proof with a median coinbase, the checkpoint must therefore trail
the tip by fewer than about 150 blocks, roughly 25 hours, instead of about
85. `advance_checkpoint` moves it to `D` blocks below a presented tip, and
anyone may call it. The SPV-checked vault only proposes that block, at most
48 blocks above the current checkpoint, and `finalize_checkpoint` moves the
checkpoint there `CHECKPOINT_DELAY` Momentums later. A late relayer
advances it again in steps of up to 185 headers.

The best tip stays within 185 headers of the checkpoint: every chain that
set it started at the checkpoint of its time, and the checkpoint only
rises. A chain as heavy as the best tip therefore always fits in one
payload, but a heavier one may not: a block at the payload's edge, 185
blocks above the checkpoint, is outweighed only by a longer chain. A miner
who presents a block there first, even one mined beside the public block,
leaves the public chain no heavier chain within the payload: a tie, or about
a tenth of a block less when a retarget falls just below the edge and the
branch stamps the period's last block just after the floor on header times
above. A finalization therefore need not pass fork choice. Every call that records a best tip drops the proposals that its
chain does not hold, so every proposal that waits lies on the best chain,
and a chain that holds the highest one whose delay has passed finalizes it.
The payload then reaches up to 48 blocks higher. A call that records a best
tip at least 137 blocks above the checkpoint while no proposal waits also
proposes the block that an advance over its chain would, so a proposal
waits whenever such a tip is recorded: such a tip leaves a heavier chain
less than a full move of the payload, and a branch of harder blocks could
outweigh the public chain's part of it with fewer blocks. A call that
presents many headers can still leave the next call no room for its proof.
That call then advances the checkpoint first, which leaves at most 137
headers to the best tip. In the SPV-checked vault it waits for the
finalization, about five minutes in the fixture.

A tie at the edge cannot deliver a forged refund there either. A delivery
carries its refund's proof beside the headers, so its chain ends below the
edge, and fork choice makes it present a chain as heavy as the best tip. A
move of the checkpoint makes room, whoever finalizes it, and the miner
could deliver from its branch in the batch that moves it, before any
relayer presents the public chain's part of the new payload. A delivery
from evidence above the checkpoint therefore also waits `MOVE_DELAY`
Momentums after each finalization, about three minutes in the fixture: one
relayer interval of at most two minutes and a call. A relayer facing a tie
wakes when the lowest proposal's delay ends, finalizes it and presents its
chain in the next round. One proposal at a time leaves 12 Momentums
between moves for deliveries. Proposals side by side lie at least 8 blocks
apart, so the moves that they allow hold a delivery back only until the
checkpoint passes the refund's block, after which the final delivery
applies, which does not wait. The wait protects only against a branch that
ends below the new edge. A branch that reaches the new edge ties the
public chain again and still fits no delivery, but a later proposal may
then lie on it, which is the capture under [Open items](#open-items).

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

The Zeno side is unchanged: Settlement acceptance and the Momentum
checkpoints carry the same trust as in the current handoff.

### Mainnet parameters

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
proposal costs 1,298,832 gas and its finalization 1,437,305; a 48-block move
over 54 headers costs 3,631,400 and 3,796,883. Moving the checkpoint 48
blocks every eight hours therefore takes about 22 million gas a day. An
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
prices. A branch that ties the public chain at the payload's edge fits a
delivery only after a move, and then waits the move delay, in which
relayers present the public chain, unless the branch also reaches the new
edge (see the open items). A miner that races that delay pays more than the
seven blocks, as [Racing the delays](#racing-the-delays) shows.

| Parameter | Fixture | What a mainnet value must cover |
| --- | ---: | --- |
| Checkpoint depth `D` | 7 | Forging `D + 1` blocks captures the probe, so `D` prices that attack. In the SPV-checked vault a deeper `D` makes a racing miner build a longer branch: with a four-hour delay, a 30 percent pool needs about 1.3 years and 66,000 BTC at depth 23 instead of 15 days and 2,100 BTC at depth 7. A relayer that proposes after every delay leaves room for depth 160 with a one-hour delay, where a 40 percent pool needs about 21 years and 1.4 million BTC. Recent evidence carries at least `D` headers, so a deep `D` leaves less room for proofs. |
| Checkpoint delay | 30 Momentums | Long enough that a private branch rarely stays as heavy as the public chain for all of it, and short enough for the checkpoint to keep pace, since it moves at most 48 blocks per delay. At six hours a 30 percent pool needs about 58 days and 7,900 BTC of forfeited rewards to capture the checkpoint, and a 40 percent pool about 2.4 days and 440 BTC. |
| Best-tip refresh | None | Relayers must present the public chain within the checkpoint delay of a proposal that it does not hold, and within the delivery delay once it is heavier than a best tip that it does not hold. The standing relayer does both. |
| Refund depth | 7 | About 3.14 BTC per block against the value of a vault. |
| Funding depth | 2 | The reorganization depth, as Phase A notes. |
| Delivery delay | 60 Momentums | At least one relayer refresh, so the public chain reaches the contract before delivery. A recent delivery also waits as long after each reorganization of the best tip, so a branch that a relayer overtook must hold the best tip for a whole delay again. A longer delay slows only refunds: at 24 hours a forged refund takes a 40 percent pool about 85 days and 15,000 BTC. |
| Move delay | 18 Momentums | One relayer interval and a call after each finalization, so the public chain outweighs a branch that tied it at the payload's edge before the wait ends. Shorter than the checkpoint delay, so one proposal at a time leaves deliveries room between moves; a refund that side-by-side proposals hold back takes the final delivery once the checkpoint passes it. |
| Header time limits | After the checkpoint's median time past and at most 2 hours after the Momentum's time | Bitcoin's own lower bound and Bitcoin Core's upper one. A forged time at the end of a period then eases the next target only by the time that the forger waits, about 7 percent a day, and at a steady block rate hardens it by at most about 10 percent. A deployment pins its checkpoint's ancestors' times and their median time past, the first floor, which must not exceed the true one; `CheckpointPin::derive` takes them from the real headers. |
| Minimum work per call | The call's confirmations at the checkpoint's difficulty | A rule rather than a number, so blocks that a forger's wait made easier do not count. After a real drop a call needs more blocks until the checkpoint passes the retarget: after 3 July 2021, ten instead of seven for a refund and three instead of two for an admission. |

#### Racing the delays

The two-step advance and the delivery delay make a miner race the public
chain. [`race.py`](delay-race/race.py) prices that race for a miner with a
share of the hashrate that follows one simple strategy. It withholds the
blocks it finds on a private branch from the public tip and shows them only
to the vault. It restarts the branch whenever the public chain gets ahead,
and it proposes a checkpoint as soon as the branch holds `D + 1` blocks.
The proposal is finalized if the branch stays at least as heavy as the
public chain for the whole checkpoint delay. The standing relayer answers
only a strictly heavier chain, so the miner wins ties. Every block that the
miner mines during the campaign is forfeited: the blocks of the branches it
abandons, and those of the winning branch, which the vault then follows but
the public chain orphans. Blocks arrive every ten minutes on average, all
with the same work, and relayers answer as soon as the public chain is
heavier. Within that model the figures are exact. The standing relayer
reads the vault at least once per interval, at most two minutes, even while
it waits out a delay, and its answer then takes a call to land, so a delay
protects only for what is left of it after that. The five-minute row barely
depends on its delay: with none, a 10 percent pool still needs about 3
years and 49,000 BTC, because the `D + 1` private blocks set it. A reaction
of three minutes turns the hour's 12 years and 190,000 BTC for that pool
into 11 years and 170,000 BTC. An advance over a heavier chain succeeds
whether or not it proposes a block, and a changed best tip starts the
relayer's next round, so against a forged refund the relayer presents its
chain at once, even while its own proposal waits out its delay. A spent gas
budget does not withhold it. The ten-minute delivery row barely depends on
its delay either: with none, a 10 percent pool still needs about 330 days
and 15,000 BTC instead of 360 days and 16,000 BTC.
[`test_delay_race.py`](../../tests/test_delay_race.py) checks them against
a simulation and requires the committed [`report.txt`](delay-race/report.txt).
Another strategy may do better, so each entry bounds from above the
expected time until a capture, if the miner keeps trying, and the rewards
that it forfeits, at 3.14 BTC a block.

| Checkpoint delay | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: |
| 5 minutes (30 Momentums) | 3 years, 50,000 BTC | 11 days, 960 BTC | 1.1 days, 150 BTC | 8.1 hours, 61 BTC | 5.5 hours, 46 BTC |
| 1 hour (360 Momentums) | 12 years, 190,000 BTC | 25 days, 2,200 BTC | 1.9 days, 260 BTC | 11 hours, 85 BTC | 7.4 hours, 63 BTC |
| 2 hours (720 Momentums) | 99 years, 1.6 million BTC | 88 days, 7,900 BTC | 3.8 days, 520 BTC | 17 hours, 130 BTC | 10 hours, 86 BTC |
| 4 hours (1,440 Momentums) | 12,000 years, over 21 million BTC | 3.6 years, 120,000 BTC | 15 days, 2,100 BTC | 1.4 days, 250 BTC | 17 hours, 140 BTC |
| 6 hours (2,160 Momentums) | over a million years, over 21 million BTC | 53 years, 1.7 million BTC | 58 days, 7,900 BTC | 2.4 days, 440 BTC | 1 day, 210 BTC |

The fixture's 30 Momentums let a 30 percent pool capture the checkpoint in
about a day for about 150 BTC. A longer delay raises the price, but the
checkpoint moves at most 48 blocks per delay, which Bitcoin mines in eight
hours on average. With a delay of eight hours or more, the checkpoint falls
ever further behind the chain, and new fundings and refunds lie beyond the
headers that a payload can carry. Six hours leaves a quarter of the
checkpoint's pace as slack. There a 30 percent pool needs about 58 days and
7,900 BTC, and a 40 percent pool about 2.4 days and 440 BTC.

A deeper checkpoint makes the branch longer, but every recent proof
carries at least `D` headers. Before a finalization, a recent proof can need
every header from the checkpoint to the tip. A relayer that moves the
checkpoint 48 blocks at a time, as the standing relayer's second instance
does on the devnet, leaves `D`, the cap and the blocks mined during the
delay there. A payload holds 185 compact headers alone, and 172 leave 624
bytes for the call's other arguments and its transaction proof, enough on
the regtest chains. Mainnet's deeper Merkle branches leave room for fewer,
and a call that does not fit waits for the next finalization. Along that
bound, a deeper checkpoint with a shorter delay prices a capture higher.
The relaying gas counts one proposal and one finalization for every 48
blocks, on the line through the contract tests' calls over 8 and 54
headers:

| Checkpoint depth | Checkpoint delay | Relaying gas a day | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 6 hours (2,160 Momentums) | 28 million | over a million years, over 21 million BTC | 53 years, 1.7 million BTC | 58 days, 7,900 BTC | 2.4 days, 440 BTC | 1 day, 210 BTC |
| 31 | 6 hours (2,160 Momentums) | 35 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 20 years, 1 million BTC | 14 days, 2,500 BTC | 2.8 days, 570 BTC |
| 55 | 6 hours (2,160 Momentums) | 43 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 2,200 years, over 21 million BTC | 60 days, 11,000 BTC | 5.8 days, 1,200 BTC |
| 79 | 6 hours (2,160 Momentums) | 50 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 220,000 years, over 21 million BTC | 230 days, 42,000 BTC | 10 days, 2,100 BTC |
| 103 | 3 hours 30 minutes (1,260 Momentums) | 55 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 1.6 years, 110,000 BTC | 15 days, 3,100 BTC |
| 123 | 10 minutes (60 Momentums) | 58 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 3.1 years, 210,000 BTC | 19 days, 4,000 BTC |

At depth 123 with a ten-minute delay, a 40 percent pool needs about 3.1
years and 210,000 BTC, and a 45 percent pool about 19 days and 4,000 BTC.
Every recent proof then carries at least 123 headers, whose checks alone
cost about 6.2 million gas, and relayers have ten minutes to answer a
proposal. With whole 80-byte headers the same bound stopped at depth 47,
where a 40 percent pool needed only about 15 days and 2,800 BTC.

A relayer that proposes again after every finalization, as the first
instance does, keeps the checkpoint closer to the tip. Before a
finalization a recent proof then needs `D` and two delays' blocks, without
the cap, which leaves room for a much deeper checkpoint at the price of
more relaying:

| Checkpoint delay | Checkpoint depth | Relaying gas a day | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 hour (360 Momentums) | 160 | 460 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 21 years, 1.4 million BTC | 40 days, 8,000 BTC |
| 2 hours (720 Momentums) | 148 | 220 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 13 years, 870,000 BTC | 33 days, 6,800 BTC |
| 3 hours (1,080 Momentums) | 136 | 150 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 8.1 years, 540,000 BTC | 28 days, 5,700 BTC |
| 4 hours (1,440 Momentums) | 124 | 110 million | over a million years, over 21 million BTC | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 5 years, 330,000 BTC | 23 days, 4,800 BTC |

An advance holds at most 185 headers, so at depth 160 one move covers at
most 25 blocks, about four times the six that Bitcoin mines in an hour on
average. Every recent proof then carries at least 160 headers, whose checks
alone cost about 8.1 million gas.

Neither cadence depends on who proposes. A caller may propose a one-block
move after every finalization, for the gas of one short advance per delay,
but the relayer's own block then waits beside that proposal for only its
own delay, and no later proposal on that chain removes it, so the
checkpoint keeps the relayer's pace. Only once seven proposals wait does a
block short of the full move wait for the next finalization, and the full
move joins them at any number. If a short proposal blocked every
longer one on its chain instead, the caller could hold the checkpoint to
one block per delay, and at depths 148 and 160 even the full move would not
fit one advance. If a higher proposal replaced a lower one, the caller could
propose one block above the relayer's just before its delay ended and so
put off every move by up to a delay, which at those depths would let a
recent proof outgrow one payload.

A forged refund needs seven private blocks and the delivery delay, which
does not limit how fast the checkpoint moves. The model counts only
branches that stay at least as heavy as the public chain for the whole
delay. The vault requires that of every recent delivery: once a relayer
presents the heavier public chain, the branch must hold the best tip for a
whole delay again before it delivers. The model's miner restarts from the
public tip when it falls behind, while a real one may keep a branch that
fell a few blocks behind, which can cost it somewhat less than the table.

| Delivery delay | 10% share | 20% share | 30% share | 40% share | 45% share |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10 minutes (60 Momentums) | 360 days, 16,000 BTC | 6 days, 540 BTC | 20 hours, 110 BTC | 6.8 hours, 51 BTC | 4.7 hours, 40 BTC |
| 1 hour (360 Momentums) | 3.7 years, 61,000 BTC | 14 days, 1,300 BTC | 1.4 days, 190 BTC | 9.6 hours, 72 BTC | 6.5 hours, 55 BTC |
| 6 hours (2,160 Momentums) | 670,000 years, over 21 million BTC | 34 years, 1.1 million BTC | 48 days, 6,500 BTC | 2.3 days, 410 BTC | 23 hours, 200 BTC |
| 24 hours (8,640 Momentums) | over a million years, over 21 million BTC | over a million years, over 21 million BTC | 5,200 years, over 21 million BTC | 85 days, 15,000 BTC | 6.8 days, 1,400 BTC |

A long delivery delay prices a single forged refund higher, but a captured
checkpoint lets its miner forge every refund without a race. The
checkpoint's price therefore bounds what all the vaults that rely on it may
hold. With a one-hour delay at depth 160, relayed after every delay for
about 460 million gas a day, a 40 percent pool needs about 21 years and 1.4
million BTC; with whole headers the same cadence reached only depth 83 and
26,000 BTC. A pool with 45 percent still needs only about 40 days and 8,000
BTC there, and no depth and delay within these bounds, even with a delay of
a few minutes, price its capture above about 9,500 BTC. A mainnet
deployment must keep the value that depends on one checkpoint below the
price for the largest share that it guards against, or add a defense that
does not rest on the delays and the depth.

## In-contract verification or a proof-carrying path

| | In-contract verification (prototype) | Proof-carrying path |
| --- | --- | --- |
| Where the check runs | In the vault call, in WASM | In a prover such as Ziren or SP1, outside the call |
| Contract inputs | Compact headers and branches: 0.75 to 2.2 KB per call in the fixtures, up to 8 KB for a full advance | A proof and its public statement |
| Who verifies | The contract | Not the contract: the module has three imports and no pairing function. Pure-WASM Groth16 verification was not measured. An experimental devnet Settlement method already verifies Groth16 proofs, so verification would sit at that boundary. |
| Protocol change | None; it fits the current ABI | A way for the vault to read a statement verified at Settlement |
| Per-call cost | 0.8 to 7.0 million gas measured for evidence-carrying calls, and 10.3 to 10.7 million for a checkpoint call over a full payload of 185 headers, about 11% of the 100 million input limit but above the executor's default plasma limit of 10 million, so the relayer service requires at least 12 million | Constant at the verifier; proving time is extra. The recorded batch proofs needed over an hour on hosted CPUs |
| Checkpoint | Needed, because a payload holds at most 185 compact headers | A proof can start at genesis and drop the checkpoint trust |
| Extra checks | Gas grows with each check | Signatures, Taproot commitments and MuSig2 key aggregation fit in the proof |
| Fork choice and freshness | Contract state | Still needed: a proof shows that a chain exists, not that it is the best one |
| Zeno validity proofs | Proof A replays the contract, so it covers these checks | A separate statement |

The in-contract path is the smaller step for the next contract version. It
removes the registrar's attestation without a protocol change, and the batch
validity proof replays its checks. A proof-carrying path suits checkpoint
advancement, where one proof could replace a long header range, and the
release side, which already uses Proof B. Neither path removes the
header-source and fork-choice trust.

## Measured cost

[`measure.sh`](vault-spv-probe/measure.sh) builds the probe with the SDK
(`bc1548d`) and executor (`a14bf0e`) that the multi-asset handoff pins, and
Rust 1.99.1 as the SDK requires. `cargo zeno` warns that its own executor pin
is `caeaf76`; the probe keeps the handoff's executor. The probe makes each
replaced call's storage writes on top of the verifier. Its evidence comes from
[`fixture.txt`](vault-spv-probe/fixture.txt). A regtest chain with 4,001
transactions in the funding and refund blocks gives 12-level branches, as in
a full mainnet block. The verifier test
[`probe_fixture.rs`](vault-spv/tests/probe_fixture.rs) regenerates the file
and requires the committed copy.

| Call | Evidence | Headers | Gas |
| --- | ---: | ---: | ---: |
| `admit_funding` | 1,302 B | 5 | 2,802,864 |
| `record_bitcoin_refund` | 1,871 B | 16 | 3,509,807 |
| Hold | 750 B | 17 | 1,860,561 |
| Re-anchor | 1,744 B | 17 | 3,157,090 |
| `claim_refund`, no evidence | 0 B | 0 | 589,353 |
| `approve_refund_delivery` | 1,744 B | 17 | 3,361,790 |
| `advance_checkpoint` | 750 B | 17 | 1,546,178 |

| `advance_checkpoint` headers | 8 | 16 | 32 | 64 | 100 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Gas | 1,112,350 | 1,516,182 | 2,323,846 | 3,939,174 | 5,756,418 |

Each header adds 50,479 gas in the probe and 50,494 in the SPV-checked
vault: three SHA-256 compressions and the checks. A txid proof in a
12-level block costs about 1.30 million gas, the difference between a
re-anchor and a hold over the same 17 headers: the transaction, the coinbase
and their two 12-level branches. A witness proof has the same parts and the
reserved value. Storage follows the executor's gas table: 16,000
gas the first time a call touches a key, plus 500 gas and 20 gas per 32 bytes
for each write.

The executor also charges every call 150 gas per 32 bytes of the instrumented
module before it runs. A call that only returns the chain ID costs 330,816 gas
on the 48,027-byte probe. The registrar-backed contract is 22,752 bytes, and
its `admit_funding` costs 179,542 gas when it stops at the registrar check.
The SDK fixes `opt-level = "z"`. A hand-unrolled SHA-256 might cut the
per-header cost, at the price of a larger module. That trade is not
measured.

Not measured: a mainnet retarget header inside the contract (it adds one
compact decode and scale; the pinned mainnet header range runs only on the
host), the gas of mainnet coinbases above the fixture's size (the open items
give their sizes), BIP340 verification in WASM, pure-WASM Groth16
verification, and the price of gas or storage quota.

## Tests

| Test | Checks |
| --- | --- |
| [`regtest.rs`](vault-spv/tests/regtest.rs) | Accepts the buried funding output and the CSV refund through the witness commitment. Refuses changed branches, indexes, coinbase branches and reserved values; short chains; low work, regtest headers under the mainnet profile and a missed target; compact records out of order or from a block of another difficulty, which hash to other blocks; a 64-byte transaction, an inner node posing as one and a funding one level below a 64-byte leaf; a proof without the block's coinbase at its depth; stale, equal-work and reorganized chains; a header more than two hours ahead of the caller's clock, or no later than the caller's floor, and the median time past at each height from the checkpoint's and its ancestors' times; the depth at the checkpoint's difficulty; changed funding terms and refund shapes; non-canonical encodings. Tells the blocks a chain holds from another branch's. Derives a checkpoint's pin from the headers back to the genesis block at every height, and one that ends at the largest height. Refuses a pin without its period's first block, an unlinked header, changed bits within a period, a missed target and, from the genesis block, other work than the headers'. |
| [`phase_a.rs`](vault-spv/tests/phase_a.rs) | Builds the Phase A binary from its own lock file and runs it on the same evidence. Both accept the funding and refund, both refuse the underconfirmed and reorganized cases, the 64-byte transaction and a wrong branch, and both pick the same tip. |
| [`chain.rs`](vault-spv/src/chain.rs) unit tests | The retarget matches rust-bitcoin 0.32.11 on 4,000 generated targets and timespans. |
| [`mainnet_retarget.rs`](vault-spv/tests/mainnet_retarget.rs) | Mainnet headers across the difficulty drop of 3 July 2021, from [`mainnet-retarget.txt`](vault-spv/tests/mainnet-retarget.txt). The verifier derives the eased bits from the ending period. Each record hashes to its mainnet block only with the bits that the verifier derives. At the checkpoint's difficulty, seven and nine blocks after the drop do not confirm a refund and ten do, two do not admit a funding and three do, while counting blocks alone seven would. Once the checkpoint passes the retarget, seven blocks suffice again. The depth's work equals seven times rust-bitcoin's work for the checkpoint's header. |
| [`mainnet.rs`](vault-spv/tests/mainnet.rs) | Ignored by default. With the header range that the regtest workflow pins, it verifies 32,258 mainnet headers in chains of 186 compact records, each header hashing to its mainnet hash, the first difficulty change and the cumulative work, and every header later than the median time past of the chain it extends. The pins derived from the real headers match the verifier's own record, ancestors' times and median time past at the range's tip, and the verifier's records and the real headers' times at the last block before the first difficulty change and at the first block after it. Pins without the period's first block or the tenth ancestor are refused. |
| [`final_chain.rs`](vault-spv/tests/final_chain.rs) | Proves the funding and the CSV refund in blocks below a stored checkpoint through header links, and reads the final evidence layout. Refuses links that miss the stored hash, a broken link, an empty or short range, a proof outside the linked headers, an orphaned block next to the final chain, and a 64-byte transaction. A refund in a 14-level block with a 3,128-byte coinbase fits a 48-header link at the payload cap, and its txid proof takes 163 bytes fewer. |
| [`core_regtest.rs`](vault-spv/tests/core_regtest.rs) | Reads the chain that Bitcoin Core mined. Checks every block's link, proof of work, Merkle root and witness commitment with rust-bitcoin, and that the vault outputs and the signed refund equal the ones the other tests build. Accepts the funding and the refund on the main chain, the reconfirmed refund on Core's heavier fork, and both through a final chain. Generates the contract's `core-fixture.txt`. |
| [`contract-spv/src/tests.rs`](contract-spv/src/tests.rs) | On the executor: the vault's lifecycle with SPV evidence, the registration rules for two vaults, a funding admitted and a refund recorded and delivered after the checkpoint passed their blocks, and an orphaned anchor held and re-anchored below the checkpoint. A link to a dropped checkpoint hash is refused, and so is a delivery before the claim's delay has passed. A checkpoint proposed on a private branch is replaced by the heavier public chain, and neither an early finalization nor one on a chain without the proposal succeeds. A held refund is replaced by a fee-bumped refund of the same output, above and below the checkpoint, after a re-anchor with the recorded txid fails. The contract's pinned checkpoint, ancestors' times and median time past are those the verifier derives from the regtest genesis header. A header one second more than two hours ahead of the Momentum's time is refused, even below a tip within the limit, and one exactly at the limit is accepted. After moves of 31, 8 and 3 blocks over times that step back and forth, the stored median time past and ancestors' times are exact, a header no later than that median is refused, and one a second later is accepted. A second deployment of the module refuses a funding that commits to the first. A checkpoint call over a full payload of 185 headers fits a plasma limit of 12 million. A miner's block at the payload's edge ties the public chain, which still finalizes the waiting proposal and then outweighs it, and an admission 137 blocks above the checkpoint proposes the full move. |
| [`core_chain.rs`](contract-spv/src/tests/core_chain.rs) | On the executor, with Bitcoin Core's blocks: the lifecycle from admission through Core's reorganization to delivery, with a record from another caller than the owner refused, the same vault proven entirely below the checkpoint, advances that keep one checkpoint hash per 48 blocks, a miner's branch at the payload's edge whose delivery waits after the checkpoint moves until the public chain outweighs it, a branch that a relayer overtook once, whose delivery waits a whole delay after it returns, a refund that Core's fork moved, whose delivery must wait for a hold, a re-anchor and a new claim, and a vault with its storage quota used up, which refuses an advance over the public chain but takes the same chain presented alone, so that the depositor's delivery from its branch fails. |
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

It differs from the probe in thirteen ways:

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
- An advance only proposes a checkpoint, and `finalize_checkpoint` moves
  the checkpoint to it `CHECKPOINT_DELAY` Momentums later, 30 in the
  fixture, if the presented chain holds it. A chain that passes fork choice
  also becomes the best tip, and one that does not still finalizes, since
  every proposal that waits lies on the best chain. Anyone may advance, and
  an advance proposes the block `D` below the tip it presents, so a caller
  who cuts the public chain just above the checkpoint proposes a one-block
  move. If that proposal blocked every longer one on its chain until it was
  finalized, the same caller could then propose the next block and hold the
  checkpoint to one block per delay. With a delay longer than ten minutes
  on mainnet the checkpoint would fall behind the chain until no evidence
  from it fit a payload. If a higher proposal replaced a lower one instead,
  the caller could propose one block above another's just before its delay
  ended, and so restart it. The vault therefore keeps every proposal on a
  chain until the checkpoint passes it, each with the Momentum of its own
  proposal. While the presented chain holds them, an advance adds its block
  if that makes the full move of 48 blocks, or lies at least
  `PROPOSAL_STEP` blocks, 8, above the highest proposal while fewer than
  `MAX_PROPOSALS`, 7, wait. The full move may lie closer than 8 blocks
  above the highest, and that gap stays as the checkpoint moves, so without
  the limit a finalization that passed only the lowest proposal could leave
  room for one more each time, up to 48. With it, at most eight wait at
  once, and a call that drops or passes them all removes their 16 leaves
  and the bits' leaf, and a finalization from a checkpoint that is not a
  multiple of 48 also that checkpoint's hash, so 18 at most. On Core's
  blocks, a finalization that passes eight costs about 0.5 million gas more
  than one that passes one. A finalization stores the highest proposal
  whose own delay has passed: the ones below it go with the old checkpoint,
  and the ones above it keep waiting. A short or late proposal therefore
  restarts no other proposal's delay, only adding a finalization, and no
  block finalizes sooner than a full delay after its own proposal. A chain
  that does not hold some proposals, which fork choice makes heavier than
  the one that proposed them, drops them. The proposals lie on one chain,
  so the ones it keeps are the lowest. Any call that presents such a chain
  drops them, not only an advance, so the branch cannot finalize them once
  it is heavier again; a new proposal waits a full delay. An advance over a
  heavier chain succeeds even when it proposes nothing, so a heavier chain
  that fits one payload can always be presented, whether or not it drops
  proposals. An advance whose tip is already the best tip and that has no
  block to add refuses with `CheckpointPending`. `present_chain` presents a
  heavier chain the same way and proposes no block of its own; at the edge
  it proposes the full move, as any call does. Otherwise, once the vault has
  a best tip, it writes no new leaf; it refuses with `KnownTip` when its tip
  is already the best tip. The first best tip also
  writes the leaf that records reorganizations, so recording one never
  needs a new leaf either. Anyone may buy storage quota for any contract,
  so a caller who used up a vault's quota could otherwise buy what its own
  calls write while each relayer's answer, which proposed a block or wrote
  that leaf, failed. A test uses up the quota, refuses an advance over the
  public chain with `StorageQuotaExceeded`, presents the same chain without
  using any quota and refuses the depositor's delivery from its branch. An
  early finalization refuses with `CheckpointTooEarly`, one whose chain
  passes fork choice but holds none of the proposals with
  `PendingCheckpointDropped`, and one whose chain neither passes fork
  choice nor holds the highest proposal whose delay has passed with the
  fork-choice error. The vault keeps the
  proposals' heights as bits above the checkpoint, in one leaf, and each
  proposal's hash and Momentum in two more. A finalization takes the new
  checkpoint's work and fields from the chain it presents and removes the
  leaves of the proposals it passes. A test proposes a checkpoint on a
  private branch, lets the heavier public chain replace it, and checks that
  neither that branch nor a heavier one without the public proposal can
  finalize. Another drops a private proposal through an admission over the
  public chain, and a longer private branch then finds no proposal to
  finalize. A third proposes a private branch's block beside a public
  proposal, lets the heavier public chain drop it and propose its own, and
  finalizes that one at once after both delays. A fourth lets the public
  chain drop five private proposals in one advance, with their leaves, and
  a fifth presents a heavier public chain beside a proposal that it holds,
  with no block to add, so that a private branch's tip no longer passes
  fork choice. A sixth lets a miner's block at the payload's edge tie the
  public chain, which finalizes the waiting full move without fork choice
  and then outweighs the miner's tip, and a seventh checks that an
  admission 137 blocks above the checkpoint proposes the full move and one
  136 blocks above it does not.
- One advance moves the checkpoint at most 48 blocks (`MAX_ADVANCE`). A final
  proof carries the headers from its block up to the next stored checkpoint,
  so the gap between stored checkpoints bounds it. Without the cap, one
  permissionless advance over a full payload moved the checkpoint 95 blocks.
  A refund just above the old checkpoint then needed a 95-header link, 7,600
  bytes, which left about 540 bytes for a witness proof. The refund's proof
  from Core's two-transaction block takes 485 bytes, and the probe's from a
  4,001-transaction block 1,165 bytes, so a refund in any but the smallest
  blocks was stranded. With the cap, a link takes at most 3,840 bytes,
  leaving about 4.3 KB for a witness proof. A 64-block cap left room for a
  coinbase of only 1,848 bytes in a 14-level block, below one that a mainnet
  pool produced; 48 blocks leave 3,128 bytes (see the open items).
- It keeps the hash of the current checkpoint and of each multiple of 48
  that the checkpoint has passed. A finalization stores the multiple it
  passes, if any, and drops the previous checkpoint's hash unless that is a
  multiple. A final link still ends within 48 headers of its block, at the
  next multiple or at the current checkpoint. When every advance kept its
  hash, advancing one block at a time could use about 5 MB of storage quota a
  year. The hashes now grow by one 96-byte leaf per 48 blocks, about 105 KB a
  year, however often anyone advances. A one-block move on Core's chain costs
  1,298,832 gas to propose and 1,437,305 to finalize, and leaves the stored
  total unchanged. A relayer derives the stored heights from the current
  checkpoint.
- A claim records its Momentum, and both delivery calls refuse with
  `DeliveryTooEarly` until `DELIVERY_DELAY` Momentums, 60 in the fixture,
  have passed since it. A finalization records its Momentum too, and a
  delivery from evidence above the checkpoint refuses with
  `CheckpointJustMoved` until `MOVE_DELAY` Momentums, 18 in the fixture,
  have passed since it. A test on Bitcoin Core's blocks lets a miner's
  branch that holds the refund tie the public chain at the payload's edge,
  where the delivery does not fit, finalize the waiting full move and
  refuse its delivery until the public chain, presented within the wait,
  makes it stale. The vault also records the Momentum whenever the best tip
  moves to a chain without the one before, and a delivery from evidence
  above the checkpoint refuses with `ChainJustReorganized` until
  `DELIVERY_DELAY` Momentums have passed since it, or when its own chain
  would move the best tip so. A recent delivery reads that Momentum and the
  claim's anchor for about 70,000 gas, a call that reorganizes the best tip
  stores the Momentum for about 45,000 to 57,000 more, and every other call
  that presents a new tip searches down from its tip for the old one, for
  up to about 11,000 in these tests. A miner can put off recent deliveries
  this way, for the price of a branch without the best tip that outweighs
  it, about two blocks for each delay, and so can a stale block that a
  relayer presented; the relayer's answer is a reorganization too, and
  while the miner's tip is the best tip no honest chain delivers. Such a
  refund then takes the final delivery once the checkpoint passes its
  block. A recent delivery must also prove the refund in the claim's
  anchor, or it refuses with `RefundAnchorMismatch`: the same signed refund
  in a block that a branch mined later on the best tip would otherwise
  deliver in one call, without racing the public chain. A second test lets
  the miner's branch outweigh a tip that a relayer presented once after the
  claim, refuses its delivery until the branch has been the best tip for a
  whole delay, and makes it stale when the relayer answers within the
  delay. A third presents Core's fork, which holds the refund at 109
  instead of the anchor at 108, without a hold, and refuses its delivery
  until a hold, a re-anchor and a new claim have waited a whole delay.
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

[`check.sh`](contract-spv/check.sh) builds the vault with the pinned SDK and
executor. The executor's test server runs every call at Momentum zero, so
`check.sh` first applies two [patches](contract-spv/harness): an optional
Momentum on the server's call and deposit commands, and
`TestDomain::set_momentum` in `zeno-testing`. They leave execution and
metering unchanged, and they stand in for the change requested as
[Zeno-L2/zeno-executor#3](https://github.com/Zeno-L2/zeno-executor/issues/3).
It then runs the executor tests on the probe's fixture and on
Bitcoin Core's chain.

The probe and the vault bind their contract ID in the admission
commitment. The executor derives the ID from the deployer, the finalize's
input index and the chain ID, and the index depends on how many 15 KiB
chunks the module takes. Both test suites therefore finalize every
deployment at input 20, after calls to a missing contract that fail
validation, so both contracts get the one ID that the committed fixtures
bind however their modules grow.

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
about 2,050. The larger modules add about 18,000 gas to every call since
`8060df7`. The figures below include all of it, for the module at
`5620fdd`; they appear in that revision's `spv-vault` job log.
[Gas run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50688344082/job/156409532637)

| Call | Evidence | Gas |
| --- | ---: | ---: |
| `admit_funding` | 1,302 B | 2,965,197 |
| `admit_final_funding`, six linked headers | 1,566 B | 2,626,998 |
| `register`, with the ZNN deposit | 0 B | 767,141 |
| `authorize` | 0 B | 858,466 |
| `record_bitcoin_refund` | 1,871 B | 3,604,033 |
| `record_final_bitcoin_refund`, one linked header | 1,251 B | 2,498,253 |
| `hold_bitcoin_refund` | 750 B | 2,073,993 |
| `hold_final_bitcoin_refund`, one linked header | 86 B | 903,376 |
| `reanchor_bitcoin_refund` | 1,744 B | 3,224,482 |
| `reanchor_final_bitcoin_refund`, one linked header | 1,080 B | 2,115,068 |
| `replace_bitcoin_refund`, 24 headers | 2,223 B | 4,012,029 |
| `replace_final_bitcoin_refund`, seven linked headers | 1,731 B | 2,832,077 |
| `claim_refund`, no evidence | 0 B | 862,038 |
| `approve_refund_delivery` | 1,744 B | 3,591,929 |
| `approve_final_refund_delivery`, one linked header | 1,080 B | 2,399,555 |
| `advance_checkpoint`, a proposal over 17 headers | 750 B | 1,726,135 |
| `finalize_checkpoint`, 17 headers | 750 B | 1,858,097 |
| `advance_checkpoint` dropping five proposals, 49 headers | 2,158 B | 3,827,875 |
| `advance_checkpoint`, the full move beside six proposals, 185 headers | 8,142 B | 10,290,202 |
| `finalize_checkpoint` passing seven proposals, 185 headers | 8,142 B | 10,746,479 |
| `finalize_checkpoint` without fork choice, 48 headers | 2,114 B | 3,419,103 |
| `admit_funding` proposing block 48, 137 headers | 7,110 B | 9,714,619 |

Each figure includes the executor's charge for the larger module. The two
calls over 185 headers need more than the executor's default plasma limit
of 10 million, so their tests give their calls 12 million, the least that
the relayer service accepts; each further proposal passed or dropped adds
about 70,000. A final proof hashes each linked header once and checks no
work, so it costs less than a proof above the checkpoint over the same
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

The contract tests in
[`core_chain.rs`](contract-spv/src/tests/core_chain.rs) first advance the
checkpoint, as relayers would. Before compact headers they had to, because
from the genesis checkpoint the funding proof needed 103 headers, more than
a payload held. One advance over the first 100 headers proposes block 48,
the most one advance moves it, and its finalization stores it; records from
genesis, or from block 94, are then hashed onto block 48 and miss the
target. The first test then admits the funding, registers and authorizes
the deposit, refuses a relayer's record of the refund at 108 and records
the owner's, holds the anchor on Core's heavier fork, refuses a re-anchor
from the stale branch, re-anchors at 109, claims and delivers. The second
test advances twice along the fork to 120, which stores blocks 96 and 113,
then admits the funding, records the refund and delivers it through final
proofs. A third test advances one block at a time and then past blocks 48
and 96, and checks which checkpoint hashes remain. A fourth proposes block
1 over a chain cut at block 8 and block 23 beside it over 30 headers. One
Momentum before block 1's delay ends, the chain to 31 becomes the best tip
without proposing block 24, since that lies within 8 blocks of block 23,
while block 41 joins them and block 48, the full move, joins them 7 blocks
above it. The finalizations then store block 1 at its delay's end, block 23
one Momentum later with blocks 41 and 48 left waiting, and block 48 a full
delay after its own proposal. A fifth proposes blocks 1 to 46 nine apart
and then the full move, and finalizes the lowest proposal once a Momentum
while it proposes a block 8 above the highest and the new full move. Once
seven wait, only the full move joins them, so no more than eight wait, and
one finalization passes all eight and removes their leaves. A sixth lets a
miner's branch that holds the refund tie the public chain at the payload's
edge and finalize the waiting full move, and refuses its delivery through
the move delay, by whose end the public chain has made the branch stale. A
seventh records a refund on a miner's branch, claims it and lets a relayer
present the heavier public chain once. When the claim's delay has passed,
the branch outweighs that tip but cannot deliver. Once presented, it waits
a whole delivery delay, within which the relayer's answer makes it stale,
and only a branch that stays the best tip for a whole delay delivers. An
eighth records the refund at 108 and lets a relayer present Core's fork,
which holds it at 109, without a hold. The delivery from the fork is
refused, since it does not prove the anchor, until a hold cancels the claim
and the refund is re-anchored at 109 and claimed again. A ninth uses up the
vault's storage quota once the refund is recorded and claimed from the
depositor's branch. The relayer's advance over the public chain fails with
`StorageQuotaExceeded`, the same chain presented alone uses no quota, and
the depositor's delivery, with the quota it bought, is stale. Each block
holds only the coinbase and one transaction, so these branches are one
level deep and cost less than the fixture's 12-level branches. The recent
calls present 16 more headers than they did under a 64-block cap, because
the first advance stops at block 48.

| Call on Core's blocks | Evidence | Gas |
| --- | ---: | ---: |
| `advance_checkpoint`, 100 headers | 4,402 B | 5,964,236 |
| `finalize_checkpoint`, 100 headers | 4,402 B | 6,049,745 |
| `advance_checkpoint` one block, 8 headers | 354 B | 1,298,832 |
| `finalize_checkpoint` one block, 8 headers | 354 B | 1,437,305 |
| `advance_checkpoint` past block 48, 54 headers | 2,378 B | 3,631,400 |
| `finalize_checkpoint` past block 48, 54 headers | 2,378 B | 3,796,883 |
| `advance_checkpoint` beside a one-block proposal, 30 headers | 1,322 B | 2,438,824 |
| `advance_checkpoint` of the full move beside three proposals, 55 headers | 2,422 B | 3,696,914 |
| `finalize_checkpoint` of block 23, leaving two proposals, 54 headers | 2,378 B | 3,810,688 |
| `finalize_checkpoint` passing eight proposals, 55 headers | 2,422 B | 4,340,770 |
| `admit_funding`, 55 headers | 2,822 B | 4,445,763 |
| `record_bitcoin_refund`, 66 headers | 3,391 B | 5,107,949 |
| `hold_bitcoin_refund`, 67 headers | 2,950 B | 4,611,981 |
| `reanchor_bitcoin_refund`, 67 headers | 3,264 B | 4,728,397 |
| `approve_refund_delivery`, 67 headers | 3,264 B | 5,095,863 |
| `present_chain` with the public chain, 68 headers | 2,994 B | 4,276,547 |
| `admit_final_funding`, 12 linked headers | 1,366 B | 1,886,998 |
| `record_final_bitcoin_refund`, 5 linked headers | 891 B | 1,663,835 |
| `approve_final_refund_delivery`, 5 linked headers | 720 B | 1,565,137 |

### Relayer evidence

[`spv_evidence.py`](../../vault_evidence/spv_evidence.py) builds each call's
evidence from Bitcoin Core's blocks, which it reads over RPC. It takes the
contract's stored checkpoint heights, the highest being the current one:

- a block above the checkpoint gets recent evidence, with headers from just
  above the checkpoint to the node's tip;
- a block at or below it gets final evidence, with headers up to the lowest
  stored checkpoint at or above the block, and the final variant of the call.

It refuses evidence that a call's payload cannot carry, counting the selector
and the call's other arguments. Recent evidence carries compact records and
final evidence whole headers. An advance presents at most 185 headers and
reports the height that the contract will propose; `finalize_checkpoint`
takes the same evidence. `--checkpoint` takes the contract's current
checkpoint height and derives the stored heights from it; `--stored` lists
them instead.
[`test_spv_evidence.py`](../../tests/test_spv_evidence.py) checks the proofs
against the Rust encoder. It rebuilds, byte for byte, every argument that
the contract tests pass to the vault on Bitcoin Core's blocks, and reads the
blocks through the RPC calls that Bitcoin Core serves.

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

[`spv_relayer.py`](../../vault_evidence/spv_relayer.py) decides a relayer's
next call from the vault's proven state and the relayer's Bitcoin node. It
takes the checkpoint's height and hash, the best tip's hash and work, each
proposed checkpoint's height, hash and Momentum, and the frontier
Momentum.
It counts the work of the headers that an advance would present, as the
vault's fork choice does, and returns one action:

| Action | When | Call |
| --- | --- | --- |
| `finalize` | The node's chain holds every proposal and the vault's best tip, and the lowest proposal's delay has passed; the call stores the highest whose own delay has passed | `finalize_checkpoint` |
| `replace` | The node's chain does not hold every proposal and is heavier than the vault's best tip; the call drops them, and either stores the highest proposal it holds whose delay has passed, once the lowest one's has, or proposes the chain's block if the vault takes it | `finalize_checkpoint` once that delay has passed, otherwise `advance_checkpoint` |
| `queue` | The node's chain holds every proposal, none of whose delays has passed, and the vault's best tip, and is heavier, and its block lies above the highest proposal by at least the refresh interval, 8 blocks and as many as that one lies above the one below it, or the checkpoint, while fewer than seven wait, or is the full move of 48 blocks | `advance_checkpoint` |
| `overtake` | The node's chain does not hold the vault's best tip and is heavier, and holds every proposal; the call proposes the chain's block if the vault takes it. Once the lowest delay has passed, it is enough that the node's whole chain, beyond one payload, is heavier | `advance_checkpoint`, or `finalize_checkpoint` once the lowest delay has passed |
| `advance` | Nothing is proposed, and the checkpoint can move at least the refresh interval | `advance_checkpoint` |
| `wait` | The node's chain holds every proposal and the vault's best tip, no proposal's delay has passed, and the action names the Momentum at which the lowest one's ends, and whether the node may let the relayer propose first, which only the full move rules out. Also while only the node's whole chain, beyond one payload, outweighs a best tip that it does not hold, before the lowest proposal, which it holds, has waited out its delay; the relayer then decides again at that Momentum, or after each interval | None |
| `behind` | The vault has seen a chain at least as heavy as the node's, and no `overtake` applies, or the node has no block above the checkpoint while a proposal or the best tip is above it | None |
| `disconnected` | The node's chain does not hold the vault's checkpoint | None |
| `idle` | Nothing else applies | None |

The relayer submits evidence that fork choice would refuse only to a
finalization, which takes it.
`behind` and `disconnected` need the operator: the node lags, or the vault's
checkpoint is on a branch that the node does not follow. A proposal that the
node's chain does not hold, met by `behind`, becomes the checkpoint after its
delay unless a heavier chain reaches the vault first.

A best tip that the node's chain does not hold came from a chain that
another call presented, such as the record of a forged refund on a private
branch. That chain passes fork choice until a heavier one reaches the
vault, so an `overtake` presents the node's chain once it is heavier,
however few blocks the checkpoint then moves. An advance over a heavier
chain succeeds whether or not the vault takes a block of it, so the
`overtake` presents the chain at once, beside proposals that wait too, and
proposes its block where the vault takes one. Once the lowest delay has
passed, the finalization overtakes instead, also when the best tip ties the
node's chain at the payload's edge: the checkpoint then moves, and the next
round's advance reaches past that tip.

Unless the full move is proposed, the relayer does not wait out the delay
with one read: it reads its node again after each interval, so that it can
propose its own block beside a proposal that a caller cut short to hold the
checkpoint back. It proposes beside others only a block at least as far
above the highest one as that one lies above the one below it, or the full
move, so it does not propose again over its own proposals for every new
block. A spent budget withholds a `queue`, since the lower proposals still
move the checkpoint, but not a `replace` that drops proposals the node's
chain does not hold, which could otherwise finalize after their own
delays.
[`test_spv_relayer.py`](../../tests/test_spv_relayer.py) checks each action
on Bitcoin Core's main and fork chains, and the work it counts against
Core's.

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

[`spv-relayer.ts`](spv-relayer.ts) runs the rounds. Each round reads the
vault's state, runs the decision and submits the call that it names. Then
it waits for the Momentum at which the lowest proposal's delay ends, or
sleeps. While it waits, it reads the vault again after each interval. A
heavier branch can replace a proposal during its delay, and the answer
must land before the new proposal's delay ends, which can come right after
the old one's. A call on a private branch, such as a forged refund's
record, can instead keep every proposal and make a block that the node
does not hold the best tip, and the answer must land before the delivery
delay ends, which can come before the proposal's. A changed checkpoint,
best tip or proposal therefore starts the next round at once. A tie at the
payload's edge leaves the relayer only the move delay after the next
finalization, so it then waits for the lowest proposal's delay to end
instead of an interval. Where the
node may let it propose first, the next round starts after one interval,
or when the delay ends if that comes sooner. The caller supplies the
reads, the decision and the submission, so the loop holds no keys or
clients of its own.

The loop raises an alert when a condition that needs the operator begins,
and clears it when the condition ends. The conditions are `behind`,
`disconnected`, an alert about a node, a spent gas budget, a vault with
less storage quota left than a proposal can need and, where the caller sets
a limit, a vault with less storage quota left than the limit.
Each round reports the quota left when the view carries it. A budget
counts each call's gas over a window, such as a day. It withholds calls
while the calls in the window have used its limit, so the last call can
overrun the limit by its own gas. It never withholds an answer to a
proposal or a best tip that the node's chain does not hold: that proposal
could be finalized once its delay passed, and that best tip could deliver
a forged refund once the delivery delay passed, so the relayer answers it
and keeps the budget's alert raised. Each answer needs new blocks, because
the node's chain must carry more work than the vault's best tip, so answers
can overrun a budget by at most one call per block. A relayer set to keep
running alerts on `disconnected` and on a failed round, such as a read that
failed, and tries again after its interval. Otherwise either one stops it.
A caller can also stop the loop between rounds.

Several relayers can serve one vault, and two of them can submit the same
call, such as two finalizations of one proposal when its delay ends. The
later call reverts, and the budget counts its gas: a later finalization
fails before its evidence is read, but a later advance fails only after its
headers are checked, at nearly the full call's gas. After a revert the loop
reads the vault again. If the checkpoint, the best tip or the proposal has
changed since the round read them, another call came first, so the round
records the lost race and the next round starts at once, with no alert. A
revert that the vault's state does not explain fails the round. A call that
the vault refuses for want of storage quota is different: a proposal needs
new leaves, as does the vault's first finalization, but presenting the same
chain needs none, so the loop sends `present_chain` with the same evidence
at once. The vault then still takes the node's chain as its best tip, and a
caller who buys quota for its own calls cannot keep a private branch there.
The round reports `presentedOnly` and that call's gas and does not count as
the decided call. If that call reverts too, the loop reads the vault again
in the same way, so the round fails unless another call came first. While
the vault has fewer than 240 bytes of quota left, the most that a proposal
writes, the loop raises `quota`, sends an answer's advance as
`present_chain` at once rather than after a failed call, and holds back any
other advance, which could only fail.
[`spv-relayer.test.ts`](spv-relayer.test.ts) checks the loop with scripted
rounds. The release workflow runs it before the devnet flow, and
[`check-relayer.sh`](check-relayer.sh) runs it with the same type check on
the pinned devnet's packages in the `spv-relayer` job of every pull
request's checks.

[`spv-relayer-service.ts`](spv-relayer-service.ts) runs the relayer as its
own process. Its configuration file names:

- the Zenon node and gateway, the vault's contract ID and interface, and,
  optionally, the height of the vault's constant first checkpoint, 0 by
  default;
- the relayer's key: a key file in the Zenon wallet's encrypted format, its
  password in a file or a systemd credential, the account index and the
  address that the index must derive;
- each Bitcoin node's RPC port and cookie file;
- the refresh interval, the pause between reads of the vault, at most two
  minutes, and the lag that raises an alert;
- the plasma limit of its calls, their gas budget, at least 12 million;
- the daily gas budget and the file that keeps it;
- the operator's alert command;
- and, optionally, the storage quota left, in bytes, below which it raises
  `storage`.

The service refuses a password file that its group or other users can read,
a credential that other users can read, a key file with weaker key
derivation than the SDK's default, a password that does not open it, an
account with another address, and a plasma limit below 12 million, which a
checkpoint call over a full payload of headers needs. (systemd lets the
service's user read its credential through an ACL, whose mask shows as the
group's bits.) A configuration, key, interface or budget state that it
cannot start with ends it with exit status 78. With `--check` it checks
them and opens the key, without connecting to any node. Each round reads
the storage values that the decision takes: the checkpoint's fields and
hash, the best tip's hash and work, the bits of the proposals' heights and
each proposal's hash and Momentum. Until the first `finalize_checkpoint`
stores the checkpoint's fields, the round takes the configured first
checkpoint as the vault's, so the relayer of a vault whose constant
`CHECKPOINT` lies above the genesis block builds on that block, as
`spv_evidence.py --first-checkpoint` does. Each value is proven against the
root of one batch that Settlement records, the batch of the round's first
read, so a call that the executor includes between the reads cannot mix
two states.
Where the domain keeps storage quotas, the round also reads the vault's
quota at that batch, bought and used, proven through the five leaves of its
contract view; a storage alert on a domain without quotas ends the service
with 78. A call that writes new storage past the quota fails, and the alert
gives the operator time to buy more first; until then the loop presents
its chain alone. A call counts once Settlement
accepts it and the gateway verifies its receipt for the vault, and the
budget also counts a call that reverts. After each round, before it reports
the round, the service replaces the budget's file in one rename. A restart,
even after a crash, therefore keeps every call that a reported round made.
It hands each alert to the alert command as one line of JSON on standard
input, and kills a command that takes more than a minute. An alert that the
command does not take stays in an outbox, in order, and the service tries
it again before each round and before it stops. A webhook that is down
therefore delays the alerts but does not fail the round, and the outbox
keeps the last 100. The service keeps running through failed rounds,
finishes a call it has sent, and stops between rounds on SIGTERM or SIGINT.
It prints each round, call and alert, and each alert that could not be
delivered, as a line of JSON after a marker.
[`spv-relayer-service.test.ts`](spv-relayer-service.test.ts) checks the
configuration, the checkpoint read before and after the first
finalization, the key file with its password file or credential, `--check`
and exit status 78, the budget's file, the alert command with its timeout,
and the outbox; the same two runs check it.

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

### Devnet run

The `spv-vault-devnet` mode of the
[release workflow](../../.github/workflows/zeno-release-e2e.yml) runs the vault
on the isolated devnet of the [recorded handoff](README.md#recorded-handoff),
with no registrar. [`build-contract.sh`](build-contract.sh) builds the vault
and runs its executor tests with `check.sh`. [`run-devnet.sh`](run-devnet.sh)
then starts the devnet and runs [`spv-devnet.ts`](spv-devnet.ts):

1. The flow deploys the immutable vault and reads, through `context`, the
   chain ID that the admission commitment binds with the contract ID. It
   checks that the executor derived the contract ID from the same chain ID.
   The deployment's batch reaches Settlement about four minutes after its
   pending receipt, so the flow waits for that receipt and then gives it
   twice the devnet's 300 seconds to reach the latest batch.
2. The `main` stage mines the funding and the CSV refund on Bitcoin Core for
   that chain ID, the vault's contract ID and the devnet account that
   deposits.
3. Before each call, the flow reads the vault's checkpoint from its state
   through the gateway, proven against the batch root that Settlement
   records, and `spv_evidence.py --checkpoint` builds the evidence from the
   node. The first advance proposes block 48. A second proposal on the same
   chain and a finalization right away revert; the flow reads the
   proposal's Momentum from the vault's proven state, waits 30 Momentums
   past it and finalizes block 48. The finalization reads the proposal's
   height and hash from the vault's proven state, and `answer_proposal`
   checks that the node's chain holds it. The relayer admits the funding, the
   depositor registers the ZNN deposit, authorizes the payout and records
   the refund.
4. The `fork` stage makes Core's heavier branch active. The relayer holds the
   anchor and re-anchors the refund at 109, and the depositor claims it. The
   flow reads the claim's Momentum from the vault's proven state, checks
   that an approval right away reverts, and the relayer proposes block 96 on
   the fork. The flow waits until the Zenon chain is 60 Momentums past the
   claim, which also covers the proposal's delay, and the relayer approves
   the delivery with evidence from block 48. During that wait the flow
   deploys the same module as a second vault, buys it 4,096 bytes of storage
   quota instead of the first vault's 16,384, and starts the second instance
   of the relayer's unit for it, as step 6 describes.
5. The flow relays and releases the withdrawal, then receives it on L1.
6. The [standing relayer](#standing-relayer) takes over the checkpoint as
   its own process under systemd, as the instance
   `spv-relayer@first.service`, from a devnet account of its own with fused
   plasma. Before step 2 the flow set up two instances. It installed
   `spv-relayer@.service` with a drop-in for every instance that runs it as
   the flow's user from the devnet's checkout, with its files in a
   directory of its own in the flow's work directory, which only it can
   write. The drop-in's `ExecStopPost` records how each run ended: systemd
   unloads an inactive unit, and with it its last exit. Each instance's key
   is in an encrypted key file with a random password, which
   `systemd-creds` encrypted with the host's key into the instance's own
   credential file; the flow wrote the passwords nowhere else. The flow
   serves the operator's webhook on the loopback interface. It checks the
   token, a credential that both instances share, and answers its first
   request with 503. Each instance's alert command and failure unit post to
   it with a source of their own. Each instance alerts while its vault has
   fewer than 8,640 bytes of storage quota left, 30 days of the checkpoint
   hashes that a vault keeps. The transient check from the unit's
   comment and the first instance with `--check` both opened the key. With
   the second instance's address the first instance ended with 78 and
   stayed failed, without a restart, and its failure unit's alert reached
   the webhook on its second attempt. The second instance,
   `spv-relayer@second.service`, signs from another account and relays the
   second vault from step 4 with Core alone, moving its checkpoint only by
   48 blocks at a time. From the second vault's genesis checkpoint it
   proposes block 48 and finalizes it after the delay, then does the same
   with block 96. A further move would be shorter than 48 blocks, so it
   finds nothing to submit while the first instance runs. Its vault has
   less quota left than its alert asks for, so it raises `storage` in its
   first round. The first
   instance's nodes are the flow's Bitcoin Core and a port with nothing
   behind it, which stands for a node that is down. Its first round
   finalizes block 96 and keeps block 48. It then advances to the fork's tip
   again. While that proposal waits out its delay, the flow kills the
   instance with SIGKILL. systemd restarts it 30 seconds later with the same
   configuration, and does not start the failure unit. The second run finds
   the proposal in the vault's state and, after the delay, finalizes block
   113. The `extend` stage mines block 121, and the relayer advances one
   block and finalizes block 114, which drops block 113. Neither block is
   the full move of 48 blocks, so the relayer reads the node in every round
   while each waits, and finds nothing to propose beside it. Its next round
   finds nothing to submit, and the flow stops it. The flow then buys
   16,384 more bytes of quota for the second vault, and the second
   instance's next round clears its alert. The flow stops the second
   instance and reads from the second vault's proven state that its
   checkpoint is block 96 and that it holds the same blocks 48 and 96 as the
   first vault. Proven reads of `checkpoint_hashes` check each step, and
   proven reads of each vault's contract view check the quota that the
   rounds report.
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

The flow then requires that:

- the first instance's account made seven calls, and each succeeded;
- the killed run left both of its calls in the budget's file;
- systemd restarted the first instance once, after the kill;
- the first instance ended six times, as `ExecStopPost` recorded: the check
  with exit status 0, the refused start with 78, the killed run with
  SIGKILL, and three runs that the flow stopped, each with exit status 0;
- the budget's file, kept across the four runs and the crash, holds each
  call's gas once, and the total is below the budget;
- each run started with the calls of the runs before it;
- the down node raised one alert in each of the first three runs, and the
  webhook received all three on their first attempt;
- every request to the webhook carried the token, the failure unit's alert
  was the only one after the refused start, and no alert waited in the
  outbox;
- no round of the fourth run raised an alert;
- the second instance's account made four calls for the second vault, an
  advance and a finalization of block 48 and then of block 96, each
  succeeded, and its budget's file holds their gas;
- the second instance ran once and ended once with exit status 0 when the
  flow stopped it;
- the second instance raised `storage` in its first round and cleared it in
  the first round after the purchase, the webhook received both on their
  first attempt with the second instance's source, every round before the
  purchase reported less quota left than the alert's limit, and every round
  after it more;
- every round of the first instance reported at least the alert's limit;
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

The run passed at `d860a33`; the flow took 83 minutes once the devnet was
up. It deployed the module with code hash `0250b007…`, the artifact that the
executor tests in the same job had run and the hash that `code-hash.txt`
records. The first proposal executed at Momentum 125 and was finalized
after Momentum 155. The claim executed at Momentum 247 and the proposal of
block 96 at 268, so the two delays ran together, and the delivery succeeded
after Momentum 307. Before step 2 the transient check and the first instance
with `--check` each printed the relayer's address, the contract, one node
and no spent calls, and the first instance with the second instance's
address ended with 78 and stayed `failed/failed` with no restart. Its
failure unit then posted
`spv-relayer@first.service failed with exit-code, exited 78`, and the webhook
took it on the second attempt. During the delivery's wait the flow deployed
the second vault, at input 30, bought it 4,096 bytes of quota and started
the second instance. Its first round, at Momentum 329, found 4,096 bytes
left, raised `storage` and proposed block 48, and its round at 360, when the
delay ended, finalized it. Its round at 370 proposed block 96, and its round
at 401 finalized it. Its eleven rounds from 411 to 471 found that the
checkpoint could move only 17 or 18 blocks and 3,440 bytes were left, and
submitted nothing. The first instance's first round, also at Momentum 370,
finalized block 96 for the first vault, and it proposed block 113 at 380.
The flow killed it before its next round, with both calls in the budget's
file. systemd started the second run about 30 seconds later, with those two
calls. Its first round, at 393, found the proposal in the vault's state and
waited, and its round at 411, when the delay ended, finalized block 113. Its
round at 421, before the `extend` stage mined block 121, found nothing to
submit. It proposed block 114 at 422 and finalized it at 453, when that
delay ended, and its round at 463 found nothing to submit. The flow then
read the second vault's quota with a proof, 656 of 4,096 bytes used, bought
it 16,384 bytes more and read 656 of 20,480. The second instance's round at
477 found 19,824 bytes left and cleared the alert. The flow stopped the
second instance, and proven reads showed that the second vault's checkpoint
was block 96, with the same hashes at 48 and 96 as the first vault. The
private branch's proposal executed at Momentum 478. The third run's answer
at 488 replaced it and restarted the delay. Block 116 could be finalized
after Momentum 518, and the fourth run finalized it in its first round, at
528. Its round at 538 found nothing to submit. The first instance's seven
calls used 14,199,547 gas of its budget, and its four runs started with 0,
2, 5 and 6 calls spent. The second instance's four calls used 23,001,969 gas
of its own budget. The down node
raised its alert in the opening round of each of the first instance's first
three runs, and the fourth run raised none. The webhook received seven
requests, each with the token, and took six alerts: the failure unit's, the
first instance's three and the second instance's raised and cleared
`storage`, each of the five on its first attempt. No run left an alert in
its outbox. The first instance's rounds found between 13,676 and 14,116 of
the first vault's 16,384 bytes left, and the vault had used 2,364 at the
end. The second vault had used 536 bytes with block 48 pending, 560 once it
was final, 904 with block 96 pending and 656 once that was final.
`ExecStopPost` recorded six ends for the first instance: `success exited 0`
for the check, `exit-code exited 78` for the refused start,
`signal killed KILL` for the first run, and `success exited 0` for each of
the three stops. It recorded one for the second instance:
`success exited 0` when the flow stopped it.

The module is 1,182 bytes larger than at `ede64f9` and still took five
deployment chunks, so the vaults were deployed at inputs 6 and 30 as there,
every call ran in the same batch and input, and the contract IDs, the
commitment, the funding, the refund, the blocks and the proposals are the
same bytes. The Momentums came up to one later. Every height, action, alert
and storage figure is as at `ede64f9`, except that the flow killed the first
run before it found its proposal waiting, so the first instance had one
round fewer. A payload now holds 185 headers instead of 102, so the first
vault's first proposal presented Core's chain up to its tip, block 114,
instead of stopping at block 102, and the second vault's first proposal the
fork's tip, block 120. The first vault's admission and recorded refund
therefore found block 114 as its best tip, and the second vault's proposal
of block 96 found the fork's tip as its own; none of them wrote a best tip.
The calls that presented as many headers as there carried 41 to 45 percent
less evidence. The calls
without evidence used 5,865 gas more, the charge for the larger module, and
the three that reverted before their evidence was read used 12,277 to
16,143 less, since every payload byte costs 7 gas. Of the calls that
presented as many headers as there, the finalizations and the hold, which
check headers but no depth, used 1,413 gas more for each header and 38,930
or 38,931 more besides, and the two that reverted at fork choice 39,020.
The proposals and the other calls that checked a depth, the reverted
admission included, used 1,173 to 12,213 gas less than that: at `ede64f9`
they paid 620 gas for each block from the one they checked to the tip, to
add up its work, and they now pay a few thousand gas for that work at any
depth. The admission's gas rose 24,777 less than the reverted admission's,
because it no longer wrote a best tip. The second vault's
proposal and finalization of block 96 used exactly the first vault's gas,
and its proposal and finalization of block 48 presented 120 headers for
6,943,381 and 6,987,452 gas.
`register`, `authorize`, and the one-block proposal and finalization used
exactly the gas that the contract tests measured. `claim_refund` used 28 gas
less: in those tests the re-anchored block's hash begins with a zero byte,
so the check that the refund is not on hold compares one more byte. The
first proposal and finalization cost exactly 50,494 gas per header more than
the tests on Core's chain, which present 100 headers, the hold exactly
50,494 gas per header more than the test with 67 headers, and the re-anchor
and the delivery 3 gas less than that. At `ede64f9` the calls that add up work had
cost 49,701 gas per header more than their tests and the others 49,081. The
admission cost 23,725 gas less than 50,494 per header more than the test
with 55 headers, which still writes a best tip; at `ede64f9`, when both
wrote one, it had cost 31 gas less than 49,701 per header more. The
recorded refund, which already found its best tip at `ede64f9`, cost 22,182
gas less than the test with as many headers, as it did there.
At `ede64f9` the module had been 1,321 bytes larger than at `a6d2442` and
taken five deployment chunks instead of four, so the vault was deployed at
input 6 instead of 5 and the second vault at 30 instead of 28, every call
ran one batch and one input later, and two from the second vault's
deployment on, and the contract IDs, the funding, the refund and the blocks
from 102 up changed. There the calls that checked a depth had used about
162,500 gas less and the proposals about 165,000 less, because neither
divided 256-bit numbers any more, and the calls without evidence 7,359 or
7,360 more. At `a6d2442` every call had used 900 gas more than at
`c49a226`, and a call that presented headers 22 more for each header and 31
or 33 more besides. At `c49a226` every call to the first vault had used the
same gas as in the run at `616cdc8`, where the second vault was bought as
much quota as the first, in the run at `4a6b175`, where one instance relayed
one vault, in the run at `a24d9ed`, where systemd ran the relayer without a
webhook, in the run at `64722b6`, where it ran with an encrypted key file
and a password file and the flow started it again after the crash, in the
run at `4815f4a`, where it ran as its own process without a crash, in the
runs at `041580f`, `eb8bfdd` and `002b349`, where it ran inside the flow,
and in the run at `7a6f504`, where the flow made each checkpoint call
itself. Until `ede64f9` the second vault's four calls changed by as much as
the first vault's calls with as many headers, and at `c49a226` they had
used the same gas as at `616cdc8`, so the quota it had left did not change
their cost.
[`spv-devnet-receipt.json`](spv-devnet-receipt.json) is the run's receipt. It
holds each call's send hash, input index, batch, gas and evidence size, the
proposals and their Momentums, the proven checkpoint reads, the claim's
Momentum, the L1 send and receive of the refund, each relayer round's
Momentum, state, action, reason, gas, alerts and storage quota left, and the
relayer's account,
starts, exits, alerts, budget and supervisor: its unit, its credential, the
checks before the first run, the automatic restarts and each end of the
unit, its alert channel: the webhook's requests, its deliveries and the
failure unit's alert, and the storage alert's limit with the first vault's
quota at the end. For the second vault it holds the contract, its
deployment's input index, its checkpoint and kept hashes, the quota it was
bought, its quota before and after the purchase, and the second instance's
unit, account, refresh and polling intervals, start, exit, end, budget,
alerts, calls and rounds.
[Devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50388182860/job/155458738894)

A run at `979501b`, where the relayer reads the vault after each interval
of a delay, made the same calls in the same batches and inputs with the
same gas, and every height, action, alert and storage figure was as at
`d860a33`, except that the second instance had one idle round more before
the flow bought its quota. Its Momentums came 11 to 31 later, and the flow
took 87 minutes. The second instance's rounds that finalized blocks 48 and
96, at Momentums 380 and 422, and the first instance's that finalized
blocks 113 and 114, at 434 and 476, came when their delays ended, as there.
[Devnet run at `979501b`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50409891530/job/155533376567)

A run at `c20fcd5`, where the relayer also overtakes a best tip that its
node's chain does not hold, found no such tip while nothing was pending. It
made the same calls at the same inputs with the same gas as at `979501b`.
From the first instance's finalization of block 96 on, the calls ran one
batch later. The first instance's first run found its proposal waiting
before the flow killed it, as at `ede64f9`, so that instance had one round
more, and one round of the second instance came before the `extend` stage
mined block 121. The flow took 85 minutes.
[Devnet run at `c20fcd5`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50425230133/job/155585044667)

A run at `be3c9f5`, where the relayer reads the vault again after a
reverted call, had no relayer call revert. It made the same calls at the
same inputs with the same gas as at `c20fcd5`, in the batches of `979501b`.
The first instance again found its proposal waiting before the flow killed
its first run, and the second instance had one idle round fewer than at
`c20fcd5`. Its first proposal came one Momentum later and the later
Momentums 4 to 14 earlier, and the flow took 83 minutes.
[Devnet run at `be3c9f5`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50477651742/job/155752548818)

A run at `1e708e4`, where the relayer and the checkpoint calls read the
blocks above the checkpoint by their headers alone, made the same calls at
the same inputs with the same evidence sizes and gas as at `be3c9f5`, in
the same batches, and its proposals and checkpoints held the same blocks.
The flow killed the first instance's first run before that run's next
round, so only the restarted run found the proposal waiting, and that
instance had one round fewer. Every other round's action, target and
alerts were as there, its Momentums came 9 or 10 later, and the flow took
84 minutes.
[Devnet run at `1e708e4`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50488206038/job/155784845019)

A run at `231ce93`, where the evidence builder reads the blocks above the
checkpoint by their headers and only the proven block whole, made the same
calls at the same inputs with the same evidence sizes and gas as at
`1e708e4`, in the same batches, and its proposals and checkpoints held the
same blocks. The first instance's first run again found its proposal
waiting before the flow killed it, as at `be3c9f5`, so that instance had
one round more than at `1e708e4`. Every other round's action, target and
alerts were as there, its Momentums came 4 to 7 later, and the flow took
84 minutes.
[Devnet run at `231ce93`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50500131926/job/155821431274)

A run at `3234858`, where every txid proof also proves the block's coinbase
at the same depth, made the same calls at the same inputs as at `231ce93`.
Each admission carried 172 bytes more and each re-anchor and delivery 38
more, for the coinbase and its branch, while the refund's record carried as
many as before, since its transaction lost its witness. The admissions and
the valid re-anchor and delivery cost about 0.11 million gas more, the calls
that reverted before the proof 1,870 more for their 38 bytes, the refund's
record 2,710 more and every other call 1,650 more, and the vault's module
grew by 297 bytes to 63,808. Its proposals and checkpoints held the same
blocks, and from the finalization to the fork's tip on, its calls went one
batch later. The flow again killed the first instance's first run before
that run's next round, as at `1e708e4`, so that instance had one round fewer
than at `231ce93`, and the second instance had one idle round more. Every
other round's action, target and alerts were as there, its Momentums came 8
to 15 earlier, and the flow took 84 minutes.
[Devnet run at `3234858`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50517138484/job/155874079658)

A run at `c515da5`, where a hold cancels a refund claim instead of being
refused by it and every call that presents a heavier chain drops a proposal
that chain does not hold, made the same calls at the same inputs with the
same evidence sizes as at `3234858`. The hold cost 70,071 gas more, since it
now also looks for a delivery, and the two re-anchors 46,583 and 46,581
less, since they no longer look for a claim. The calls that recorded a new
best tip with an advance cost 8,765 more for looking for a proposal, the
finalizations 1,988 more and every other call about 1,810 more, and the
vault's module grew by 298 bytes to 64,106. Its proposals and checkpoints
held the same blocks, and from the finalization to the fork's tip on, its
calls went in the batches of `231ce93` again. The first instance's first
run again found its proposal waiting before the flow killed it, as at
`231ce93`, so that instance had one round more than at `3234858`, and the
second instance had one idle round fewer. Every other round's action,
target and alerts were as there, the first instance's Momentums came up to
1 earlier or 4 later and the second's 5 later, and the flow took 83
minutes.
[Devnet run at `c515da5`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50528802694/job/155910400299)

A run at `458b49a`, where the full move of 48 blocks replaces a shorter
proposal on the same chain, made the same calls at the same inputs with the
same evidence sizes as at `c515da5`, in the same batches, and its proposals
and checkpoints held the same blocks. The devnet relayer runs with a
refresh of 1, and every proposal moves at least one block, so it never
raised one. Every call cost 300 gas more, the advances 302 or 303 and the
repeated proposal 341, as the vault's module grew by 23 bytes to 64,129.
Every round's action, target and alerts in both instances were as there,
its Momentums came 2 to 4 earlier, and the flow took 83 minutes.
[Devnet run at `458b49a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50539516947/job/155943933413)

A run at `cde1592`, where a higher block on the chain that holds a pending
proposal queues behind it instead of replacing it, made the same calls at
the same inputs with the same evidence sizes as at `458b49a`, in the same
batches, and its proposals and checkpoints held the same blocks. While each
proposal waited, the flow kept Core's tip `D` blocks above it, so no call
queued a block. The advances cost 29,950 or 34,020 gas more and the
repeated proposal 25,518 more, for looking at the queued slot, the
finalizations 25,645 more, the two finalizations that reverted 7,546 more
and every other call 8,280 or 8,282 more, as the vault's module grew by
1,387 bytes to 65,516. Since neither block 113 nor block 114 is the full
move, the first instance's second run read the node in every round while
each waited, instead of sleeping until the delay ended. It waited in 17
rounds instead of 1 before it finalized block 113 and in 21 instead of 1
before it finalized block 114, so that instance had 50 rounds instead of
14. Those rounds raised no new alert, and the webhook received the same
seven requests. Every other round's action, target and alerts in both
instances were as there, its Momentums came 5 to 7 later, and the flow took
83 minutes.
[Devnet run at `cde1592`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50552335287/job/155984011337)

A run at `5484aba`, where every proposal on the chain that holds it waits
out its own delay beside the others until the checkpoint passes it, made
the same calls at the same inputs with the same evidence sizes as at
`cde1592`, in the same batches, and its proposals and checkpoints held the
same blocks. While each proposal waited, the flow again kept Core's tip `D`
blocks above it, so no call proposed a block beside another. A proposal now
takes one bit and two leaves instead of the pending and queued slots, so
the advances that recorded a new best tip cost 55,213 to 64,698 gas less,
the repeated proposal 56,498 less, the finalizations 19,759 to 19,827 less,
the early finalization 22,779 less and the finalization with the private
branch 36,956 less. The advance with the public chain cost 3,591 more,
since it now removes the private proposal's leaves before it writes its
own, and every other call cost 4,827 to 6,930 less, as the vault's module
shrank by 1,162 bytes to 64,354. A waiting proposal held 104 bytes less of
the vault's storage quota. The first instance's second run again read the
node in every round while each proposal waited. It waited in 17 rounds
before it finalized block 113, as there, and in 19 instead of 21 before it
finalized block 114, so that instance had 48 rounds instead of 50. Every
other round's action, target and alerts in both instances were as there,
the webhook received the same seven requests, its Momentums came 6 to 9
later, and the flow took 83 minutes.
[Devnet run at `5484aba`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50567585083/job/156031850321)

A run at `84b8c45`, where at most eight proposals wait at once and an
advance over a heavier chain succeeds without proposing a block, made the
same calls at the same inputs with the same evidence sizes as at `5484aba`,
in the same batches, and its proposals and checkpoints held the same
blocks. Again no call proposed a block beside
another, and none presented a heavier chain without proposing one. Eighteen
of the calls listed below cost 1 gas more, the advance with the public
chain 1 less and the other ten the same, as the vault's module grew by 5
bytes to 64,359. The first instance's second run waited in 18 rounds
instead of 17 before it finalized block 113 and in 21 instead of 19 before
it finalized block 114, so that instance had 51 rounds instead of 48. Every
other round's action, target and alerts in both instances were as there,
the webhook received the same seven requests, its Momentums came 11 or 12
earlier, and the flow took 83 minutes.
[Devnet run at `84b8c45`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50581861778/job/156076587698)

A run at `db75954`, where a wait also ends when the vault's best tip
changes, made the same calls at the same inputs with the same evidence
sizes as at `84b8c45`, in the same batches, and its proposals and
checkpoints held the same blocks. Every call cost the same gas, as the
vault's module did not change. The first instance again read the node in
every round while a proposal waited, so a round never waited on the vault
alone. Its second run waited in 17 rounds instead of 18 before it finalized
block 113 and in 21, as there, before it finalized block 114, so that
instance had 50 rounds instead of 51. Every other round's action, target
and alerts in both instances were as there, the webhook received the same
seven requests, its Momentums came 7 or 8 earlier, and the flow took 83
minutes.
[Devnet run at `db75954`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50595490227/job/156118478182)

A run at `789e407`, where the relayer service's calls carry a plasma
limit of 12 million, made the same calls at the same inputs with the same
evidence sizes and gas as at `db75954`, and its proposals and checkpoints
held the same blocks. The calls from the first instance's finalization of
block 96 on ran one batch later. Its second run waited in 16 rounds instead
of 17 before it finalized block 113 and in 21, as there, before it
finalized block 114, so that instance had 49 rounds instead of 50, and the
second instance had one idle round more, 19. Every other round's action,
target and alerts in both instances were as there, the webhook received
the same seven requests, its Momentums came 11 to 37 later, and the flow
took 89 minutes.
[Devnet run at `789e407`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50604971559/job/156148176297)

A run at `8060df7`, where a finalization takes a waiting proposal without
fork choice and a tip 137 blocks past the checkpoint proposes one from any
call, made the same calls at the same inputs with the same evidence sizes
as at `789e407`, in the same batches, and its proposals and checkpoints
held the same blocks. Each call cost 2,364 to 7,057 more gas for the
module's new checks, except the finalization with the private branch,
which cost 42,839 more, as it now fails only after the vault reads the
proposal it would store. Its first instance's second run waited in 18
rounds instead of 16 before it finalized block 113 and in 21, as there,
before it finalized block 114, so that instance had 51 rounds instead of
49. Every other round's action, target and alerts in both instances were
as there, the webhook received the same seven requests, its Momentums came
10 to 31 earlier, and the flow took 84 minutes.
[Devnet run at `8060df7`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50615521283/job/156181316783)

A run at `209976a`, where each finalization stores its Momentum and a
delivery waits 18 Momentums after one, made the same calls at the same
inputs with the same evidence sizes as at `8060df7`, and its proposals and
checkpoints held the same blocks. The calls from the first instance's
finalization of block 96 on ran one batch earlier. Each call cost 753 to
852 more gas for the larger module, except that each finalization that
moved the checkpoint cost 28,378 to 28,431 more to store its Momentum and
the delivery 18,769 more to read it. The finalization with the private
branch reverts before it stores, so it cost 760 more and now takes 84
percent of the public one. The second instance had 18 rounds, one idle
round fewer. Every other round's action, target and alerts in both
instances were as there, the webhook received the same seven requests,
its Momentums came 2 to 8 earlier, and the flow took 83 minutes.
[Devnet run at `209976a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50631912283/job/156232410357)

A run at `38b6cc7`, where every header above the checkpoint must be later
than its median time past, made the same calls at the same inputs with the
same evidence sizes as at `209976a`, in the same batches, and its
proposals and checkpoints held the same blocks. Each call cost 11,858 to
11,870 more gas for the larger module, or 10,411 to 10,894 if it read
headers, except that each finalization that moved the checkpoint cost
26,048 to 27,955 more to keep its ancestors' times and the finalization
with the private branch, which reads them before it reverts, 30,835 more;
it still takes 84 percent of the public one. The recent delivery cost
11,674 less, as it now reads the last finalization's Momentum with the
checkpoint. The first instance's second run waited in 18 rounds, as there,
before it finalized block 113 and in 20 instead of 21 before it finalized
block 114, so that instance had 50 rounds instead of 51. Every other
round's action, target and alerts in both instances were as there, the
webhook received the same seven requests, its Momentums came 15 to 44
later, and the flow took 89 minutes.
[Devnet run at `38b6cc7`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50643264265/job/156268055435)

A run at `4f9aaf1`, where a recent delivery proves the refund in the
claim's anchor and waits a whole delay after each reorganization of the
best tip, made the same calls at the same inputs with the same evidence
sizes as at `38b6cc7`, and its proposals and checkpoints held the same
blocks. The calls from the first instance's finalization of block 96 on
ran one batch later. Each call cost 2,256 to 2,365 more gas for the larger
module, or 3,763 more for the advance by one block, which finds the old
tip among its headers. The hold, the advance on the private branch and the
advance with the public chain each moved the best tip to a chain without
the one before, so they cost 60,718, 31,982 and 34,514 more to store that
Momentum, and the recent delivery 72,254 more to read it and the claim's
anchor. An early delivery now takes 11 percent of the valid one. The first
instance's first run stopped before it waited, one round sooner than
there, and its second run waited in 18 rounds, as there, before it
finalized block 113 and in 21 instead of 20 before it finalized block 114,
so that instance had 50 rounds, as there. The second instance had 20
rounds, two idle rounds more. Every other round's action, target and
alerts in both instances were as there, the webhook received the same
seven requests, its Momentums came 13 to 37 earlier, and the flow took 85
minutes.
[Devnet run at `4f9aaf1`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50665853054/job/156338729568)

A run at `5620fdd`, where only the owner records a refund and a chain can
be presented alone, made the same calls at the same inputs with the same
evidence sizes as at `4f9aaf1`, in the same batches, and its proposals and
checkpoints held the same blocks. The depositor now recorded the refund,
which cost 5,052 more gas for the owner check and the larger module. Every
other call cost 3,001 to 3,057 more for the larger module, except that each
vault's first proposal, which finds its first best tip, cost 30,176 more to
write the reorganization's leaf, and the hold, which now overwrites that
leaf, 12,991 less. The second vault therefore used 836 bytes of quota
instead of 764, 72 more for that leaf, and the first vault as many as
there, since at `4f9aaf1` its hold had written the leaf. Neither instance
raised the quota alert. The first instance's rounds were as there; the
second instance had 19 rounds, one idle round fewer. Every other round's
action, target and alerts were as there, the webhook received the same
seven requests, its Momentums came one earlier to nine later, and the flow
took 84 minutes.
[Devnet run at `5620fdd`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50688354578/job/156409571733)

Earlier runs at `1be011b`, `2f04224` and `5a4ba61`, before the two-step
advance, passed the same lifecycle with a 64-block cap. The first also kept
every checkpoint hash, and the third added the delivery delay. A fourth run
at `d52deb8` passed steps 1 to 6 with the two-step advance, and a fifth at
`141783e` passed all seven steps before the admission commitment bound the
contract ID. The sixth, at `7a6f504`, passed them before the standing
relayer took over steps 6 and 7. The seventh, at `002b349`, deployed
`26f840b0…`, built while the vault's code hash still depended on the work
directory. The eighth, at `eb8bfdd`, ran the relayer before it kept a gas
budget. The ninth, at `041580f`, ran it with a budget inside the flow, from
the flow's account and with one node. The tenth, at `4815f4a`, ran it as its
own process in three runs, with a plaintext key file and no crash. The
eleventh, at `64722b6`, ran it with an encrypted key file and a password
file, and started it again by hand after the crash. Two attempts under
systemd stopped after it. At `5eb14c9` the service refused its credential,
whose group bits show the ACL that lets the service's user read it. At
`15e85ff` the flow could not read how the stopped second run ended, because
systemd had unloaded the inactive unit. The twelfth, at `a24d9ed`, ran the
relayer under systemd before its alerts reached a webhook. The thirteenth,
at `4a6b175`, ran one instance of the relayer for one vault. The
fourteenth, at `616cdc8`, ran a second instance for a second vault, before
the relayer read the vault's storage quota. The fifteenth, at `c49a226`,
ran before the vault limited header times. The sixteenth, at `a6d2442`, ran
before the vault asked each depth for work at the checkpoint's difficulty.
The seventeenth, at `ede64f9`, ran before the vault took compact headers
above its checkpoint.
[First devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48533989689/job/149108390489)
· [Second devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/48568215493/job/149228759346)
· [Third devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/49785444624/job/153379172064)
· [Fourth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/49855593969/job/153626331725)
· [Fifth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/49877943384/job/153705474468)
· [Sixth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/49908629972/job/153815340196)
· [Seventh devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50150383361/job/154646210772)
· [Eighth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50169857164/job/154714697765)
· [Ninth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50191692001/job/154790398732)
· [Tenth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50193969212/job/154798127727)
· [Eleventh devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50211333778/job/154856350540)
· [Stopped attempt at `5eb14c9`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50227168170/job/154908331475)
· [Stopped attempt at `15e85ff`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50240268725/job/154950953990)
· [Twelfth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50252697614/job/154991718059)
· [Thirteenth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50271758447/job/155055641306)
· [Fourteenth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50291412580/job/155122234909)
· [Fifteenth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50309872548/job/155185104134)
· [Sixteenth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50332372288/job/155263145620)
· [Seventeenth devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50356992289/job/155348850135)

| Call on the devnet | Evidence | Gas |
| --- | ---: | ---: |
| `context` | 0 B | 447,163 |
| `advance_checkpoint`, 114 headers | 5,018 B | 6,671,236 |
| `advance_checkpoint` again on the same chain, reverted | 5,018 B | 6,531,507 |
| `finalize_checkpoint` before the delay, reverted | 5,018 B | 534,964 |
| `finalize_checkpoint`, 114 headers | 5,018 B | 6,756,745 |
| `admit_funding` for another account, reverted | 3,306 B | 4,395,351 |
| `admit_funding`, 66 headers | 3,306 B | 4,954,500 |
| `register`, with the ZNN deposit | 0 B | 767,141 |
| `authorize` | 0 B | 858,466 |
| `record_bitcoin_refund`, 66 headers | 3,391 B | 5,061,821 |
| `hold_bitcoin_refund`, 72 headers | 3,170 B | 4,865,521 |
| `reanchor_bitcoin_refund` from the lighter branch, reverted | 3,220 B | 4,239,586 |
| `reanchor_bitcoin_refund`, 72 headers | 3,484 B | 4,980,894 |
| `claim_refund` | 0 B | 862,010 |
| `approve_refund_delivery` before the delay, reverted | 3,484 B | 614,245 |
| `advance_checkpoint` to the fork's tip, 72 headers | 3,170 B | 4,506,223 |
| `approve_refund_delivery`, 72 headers | 3,484 B | 5,348,360 |
| A second `approve_refund_delivery`, reverted | 3,484 B | 516,575 |
| `finalize_checkpoint` to the fork's tip, 72 headers | 3,170 B | 4,640,268 |
| `advance_checkpoint` again to the fork's tip, 24 headers | 1,058 B | 2,082,223 |
| `finalize_checkpoint`, 24 headers | 1,058 B | 2,216,268 |
| `advance_checkpoint` by one block, 8 headers | 354 B | 1,298,832 |
| `finalize_checkpoint` by one block, 8 headers | 354 B | 1,437,305 |
| `advance_checkpoint` on the private branch, 8 headers | 354 B | 1,327,052 |
| `advance_checkpoint` with the public chain, replacing it, 9 headers | 398 B | 1,436,568 |
| `finalize_checkpoint` with the private branch, reverted | 354 B | 1,256,588 |
| `finalize_checkpoint` of public block 116, 9 headers | 398 B | 1,487,940 |
| `advance_checkpoint` of block 48 for the second vault, 120 headers | 5,282 B | 6,974,236 |
| `finalize_checkpoint` of block 48 for the second vault, 120 headers | 5,282 B | 7,059,745 |

A reverted call still costs its caller the gas spent until the check that
failed. Evidence for the wrong account or from a lighter branch fails after
the headers are checked, so it cost 89 and 85 percent of the valid call,
and a repeated proposal 98 percent. A finalization with the private branch
fails at fork choice once the vault finds that the branch does not hold the
proposed block, after its headers, at 84 percent of the public one. An
early delivery or finalization fails before the evidence is read, at 11 and
8 percent.

## Open items

- The checkpoint hashes kept at multiples of 48 still use about 105 KB of
  storage quota a year, since the executor counts 64 bytes per leaf plus
  its value, and every vault adds its own leaves. Once the purchased quota
  runs out, every call that writes new storage fails until someone buys
  more. The standing relayer reads each vault's proven quota in every round
  and alerts its operator below a limit of their choice, but someone must
  still buy the quota. Admissions draw on the same quota: anyone can admit
  a real funding transaction that pays the smallest standard output to a
  key of their own, with the commitment, and its eight leaves take about
  0.7 KB for the transaction's fee and the call's gas, while the output can
  be spent back later. A vault whose quota runs out stops its checkpoint,
  since proposals need new leaves. Its best tip still follows the public
  chain, because `present_chain` writes no new leaf and the standing relayer
  sends it when the vault's quota cannot hold a proposal, so a caller who
  buys quota for its own calls still cannot deliver from a private branch.
  That holds until the public tip lies `EDGE` blocks above the stopped
  checkpoint, about 23 hours of blocks, where a presentation with no
  proposal waiting proposes the full move and needs new leaves too.
  An honest owner's record, claim and delivery write new leaves too, so the
  owner must then buy quota for them.
- Every proof carries its block's coinbase, which fixes the tree's depth
  (see [Inclusion](#inclusion)). Next to a 48-header final link, the payload
  leaves a witness proof room for a coinbase of about 3.2 KB in a 13-level
  block and 3,128 bytes in a 14-level one. A replacement also carries the
  anchor revision, so its limit is eight bytes lower. A final re-anchor or
  delivery carries an eight-byte argument too, but its txid proof has no
  reserved value and carries the refund without its witness, so its limit
  is 3,291 bytes. A late admission's limit depends on the size of the
  funding transaction. A test in
  [`final_chain.rs`](vault-spv/tests/final_chain.rs) mines a 14-level block
  of 8,193 transactions whose coinbase pays 90 outputs and takes 3,128
  bytes, and proves its refund through a 48-header link in exactly 8,192
  bytes, and by its txid in 163 bytes fewer. A pool that pays many miners
  from its coinbase can exceed that. A refund in such a block must then be
  recorded and delivered before the checkpoint passes it, and that window is
  often empty. Once the tip lies seven blocks above the refund's block,
  anyone can propose a block at or above it, which the checkpoint can pass
  `CHECKPOINT_DELAY` Momentums later, while the delivery comes at least
  `DELIVERY_DELAY` Momentums after a claim that needs the six blocks above
  the refund. The window is open only if the seventh block came more than
  the difference, five minutes in the fixture, after the sixth, about 60
  percent of the time, and a longer delivery delay on mainnet would close it
  more often. A refund that misses it cannot be delivered at all. Smaller
  advances do not help: fork choice makes an advance present at least the
  best tip that any call has shown, and a finalization drops the previous
  checkpoint's hash unless it is a multiple of 48, so a final link can
  always need 48 headers. Hashing the coinbase from a SHA-256 midstate would
  carry only its end, but the proof must still show that the commitment is
  one of its outputs.

  [`sample.py`](coinbase-sample/sample.py) measured the coinbases on
  mainnet. It read every fourth block of the 2,016 up to height 979,560 from
  mempool.space and checked each header and coinbase against their hashes
  ([`sample.json`](coinbase-sample/sample.json)). The median stripped
  coinbase was 401 bytes, the 99th percentile 1,013 bytes and the largest
  1,878 bytes. All six above 1,000 bytes came from OCEAN, which pays its
  miners from the coinbase. Every sampled block left room for a 64-header
  final link next to the vault's 233-byte refund, but the largest coinbase,
  in a 13-level block, left exactly 64. Eleven blocks had 14 levels, where a
  64-header link left room for only 1,848 bytes, so an OCEAN block of that
  depth would not have fit. The 48-block cap raises that limit to 3,128
  bytes, above every sampled coinbase.
- A private branch at the payload's edge. A finalization need not pass fork
  choice, so a tie at the edge holds the checkpoint back only while the
  public chain's waiting proposal waits out its delay. A branch that forks
  below the full move and reaches the edge first still takes the
  checkpoint, as it could before, even beside shorter proposals that it
  holds whose delays end with its own or within the relayers' reaction time
  before it, since a finalization takes the highest proposal whose delay
  has passed; it needs at least 137 private blocks, so every relayer must
  stall for a day or more first. A forged retarget makes blocks at most
  about 10 percent harder at a steady block rate, since every header must
  be later than the checkpoint's median time past, so a branch that ends
  fewer than 137 blocks above the checkpoint cannot outweigh the public
  chain's part of a payload. At depth `D` a finalization at the edge moves
  the checkpoint only `185 - D` blocks, 25 at depth 160.
- Mainnet parameters, priced under [Mainnet parameters](#mainnet-parameters):
  the checkpoint depth `D`, the relayers' refresh interval, the
  confirmation depths, and the delivery and checkpoint delays. With the
  two-step advance, capturing the checkpoint needs a private branch that
  stays as heavy as the public chain for the whole checkpoint delay, so the
  delay must cover the relayers' response time.
  [Racing the delays](#racing-the-delays) prices a capture by a 40 percent
  pool at about 210,000 BTC at depth 123 when the checkpoint moves 48 blocks
  at a time, and at about 1.4 million BTC at depth 160 when relayers move it
  after every one-hour delay, for about 460 million gas a day. A 45 percent
  pool needs at most about 9,500 BTC. The value that depends on one
  checkpoint must stay below the price for the largest share it guards
  against, unless another defense joins the delays.
- A freshness bound against a stale view. The delivery delay is in place,
  but its tests need the harness patches until
  [Zeno-L2/zeno-executor#3](https://github.com/Zeno-L2/zeno-executor/issues/3)
  or an equivalent change lands upstream.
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
  in 48-block steps costs about 22 million gas a day, and the relayer must
  answer, within the checkpoint delay, any proposal that the public chain
  does not hold. It answers even once its budget is spent.
