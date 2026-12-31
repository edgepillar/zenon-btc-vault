# The design of the vault on a light client

This note says how a [Bitcoin light client](light-client/README.md) keeps up
with Bitcoin inside a Zeno domain, how a
[vault](contract-light-client/README.md) holds it, what both cost and what a
forgery would cost. The pages of the two list the rules that have to hold, with
their code and tests, and the vault's page says how to run it. An [older
note](registrar-spv.md) has what came before: the evidence for each fact, the
verifier that both vaults share, the model that prices an attack, and a vault
without a light client.

Both are prototypes that nobody has audited. The light client could also run in
a domain's runtime, where it would cost less, but it is no part of Zeno, and no
domain runs it.

| Part | Path |
| --- | --- |
| The light client | [`light-client`](light-client/README.md) |
| The vault, its rules, and how to run it | [`contract-light-client`](contract-light-client/README.md) |
| What a relayer sends, and its random worlds | [`light_relayer.py`](../../vault_evidence/light_relayer.py), [`light_vault_world.py`](../../tests/light_vault_world.py) |
| The relayer, and the devnet flow with its receipt | [`light-relayer-service.ts`](light-relayer-service.ts), [`light-devnet.ts`](light-devnet.ts), [`light-devnet-receipt.json`](light-devnet-receipt.json) |
| The vault on the public Signet | [`signet.rs`](contract-light-client/src/signet.rs), [`light-signet.ts`](light-signet.ts), [`signet_light_vault.py`](../../tests/signet_light_vault.py) |
| A rehearsal of a deployment on mainnet's own blocks | [`light-mainnet.ts`](light-mainnet.ts), [`light-mainnet-receipt.json`](light-mainnet-receipt.json), [`header_node.py`](../../tests/header_node.py) |
| What a depositor sends, and the programs that do | [`light_owner.py`](../../vault_evidence/light_owner.py), [`light-deposit.ts`](light-deposit.ts), [`light-refund.ts`](light-refund.ts) |
| When a payout may go out, and the program that says so | [`light_release.py`](../../vault_evidence/light_release.py), [`light-release.ts`](light-release.ts) |
| What the programs know of the module, from its build | [`light_rules.py`](../../vault_evidence/light_rules.py), [`light-rules.ts`](light-rules.ts) |
| A release key that several wallets share | [`light_wallet.py`](../../vault_evidence/light_wallet.py), [`regtest_light_wallet.py`](../../tests/regtest_light_wallet.py), [`light_wallet_world.py`](../../tests/light_wallet_world.py) |
| How the vault stands, for anybody outside | [`light_status.py`](../../vault_evidence/light_status.py), [`light-status.ts`](light-status.ts) |

## The light client

Anyone relays headers to the client, and it checks each one once. It keeps every
known block above its root, on whichever branch, so a heavier branch may arrive
in pieces and no single input has to carry the whole depth. The best chain is
the one with the most work, and the first of equals. In a domain's runtime it
takes the place of the older vault's checkpoint, best tip and proposals, for
every contract at once.

More confirmations alone would not be enough, for the reason that the [older
vault's checkpoint moves in two steps](registrar-spv.md#mainnet-parameters): the
client sees only what somebody relays, so a private branch leads until somebody
relays the public one. A caller therefore asks for how long a block has been so
deep, at the root's difficulty, and waits out a delay in which others can
answer. The root moves by the same rule. Time counts only as far as others could
answer in it: after a pause of Settlement, however long, the client's clock has
moved by a small fixed part of the delay. Several pauses in a row, with less
time between them than a relayer needs, each give away that part, so it has to
be small against the delay. While Settlement runs, one input of any kind within
that part of the delay keeps the clock at full speed.

A fall of the difficulty slows the root, as it slows the older vault's calls. On
mainnet's blocks around 3 July 2021, when it fell by 27.9 percent, a depth of
576 blocks took up to 800 until the root had passed the change.

A vault beside such a client asks much less of Bitcoin. The older vault has
sixteen calls for the checkpoint, the deposits and the refunds, where an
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

Until 27 December 2026 one such case was left. A client to which nobody relays
for weeks gets all the blocks at once, and its root then has to pass them. The
client worked out where the missing work was reached as if all blocks had the
tip's difficulty. With several changes of the difficulty on the way that was
wrong, and it searched through all of them. With the blocks of five weeks from
July 2021 on, four steps of the root read more than fifty values, and a `tick`
of the vault below needed 2.86 million gas. No call fit an input any more, so
the client would have stood still for good, with every deposit in it. Now each
look goes by the work of the block that it looks at, and each step of the root
starts where the last one ended. That takes nine values at most on mainnet's
blocks, however far the root lies behind, and [the vault catches
up](../../tests/light_vault_history.py) with no call above 1.7 million gas.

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

## The vault

[`contract-light-client`](contract-light-client/README.md) is a vault with that
light client in its own storage. It needs no change of the runtime. A call
carries a few headers and never the depth, so every call fits the 2 million gas
of an input on mainnet, at the starting values of the new gas table. Seven calls
take the place of the older vault's sixteen:

- Anyone relays headers with `relay`, and keeps the client's clock running with
  `tick` while no block comes.
- Anyone makes room for blocks to come with `fill`.
- The owner hands the deposit over with `register`, which takes the proof of the
  funding output with it. The funding commits to the terms, with the deposit and
  the bitcoin as two amounts.
- `authorize` issues the one authorization.
- `refund` takes the proof of the depositor's refund and pays the deposit back.
  A record, a claim, holds, anchors and a delivery are gone, since the client
  itself waits out the time in which somebody could show a heavier chain.
- `coinbase` takes the coinbase of the refund's block in pieces, where it does
  not fit the refund's proof.

## What each call costs

[`check.sh`](contract-light-client/check.sh) runs its tests twice. The first
time it takes the pinned executor. The second time it takes a copy with the
[starting values](contract-light-client/harness/next_gas_table.py) of the new
table, and gives no call more than 2 million gas. The refund and the funding lie
in blocks of 4,001 transactions, unless the table says otherwise. A
[sample](coinbase-sample/sample.json) of mainnet's blocks has no longer proof
than the refund in a block with 14 levels.

| Call | Gas today | With the starting values of the new table |
| --- | ---: | ---: |
| `relay` with a block, and a step of the root | 638,796 | 1,004,510 |
| `relay` with four blocks, and four steps of the root | 999,842 | 1,517,838 |
| `tick` | 452,826 | 810,790 |
| `fill` | 569,413 | 969,767 |
| `register` | 1,046,742 | 1,450,132 |
| `register` in a block with 14 levels and a coinbase of 2,816 bytes | 1,353,171 | 1,765,983 |
| `authorize` | 457,236 | 815,790 |
| `refund` | 1,053,562 | 1,458,156 |
| `refund` from a block that the root has passed, with seven headers | 1,117,217 | 1,505,609 |
| `refund` in a block with 14 levels and a coinbase of 1.9 KB | 1,287,263 | 1,703,389 |
| `coinbase` with a piece of 7,936 bytes | 1,189,725 | 1,578,225 |
| `refund` under a coinbase of 990,000 bytes that came in 125 pieces | 1,091,444 | 1,495,722 |

One of the tests lets a module with mainnet's rules follow 22,300 of mainnet's
blocks from height 689,300 on, some 145 days with eleven changes of the
difficulty, among them the fall by 27.9 percent. The root waits for a depth of
576 blocks and for six hours. The relayer sends an input for every four blocks
and at least one an hour. With the new table the dearest of them takes 1,640,477
gas, and all of them together 58 million a day. A relayer that starts four days
behind needs 48 inputs. With today's table it is 39 million a day, where the
checkpoint of `contract-spv` takes about 200 million at that depth.

The new table charges for each value by the length of its proof, so a call costs
more in a larger state. These figures take 17 levels, as in a tree of 100,000
values. With 37 levels, enough for over a hundred billion, every call of these
tests still fits. A `register` beside the longest coinbase takes 1,855,983 gas
then, and the dearest input over the 22,300 blocks 1,929,868. The specification
leaves open whether the runtime's own record of a contract's balance will cost
something too, some 20,000 gas for a `register` and a `refund`.

On 28 December 2026 the same test followed the 22,617 blocks from height 959,444
up to that day's tip, with [`light_root.py`](../../vault_evidence/light_root.py)
pinning the first of them as the root. The dearest input took 1,641,668 gas with
the new table, and a day 56 million.
([Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52387669555/job/162044082643))

## What proving a call costs

On a domain with validity proofs somebody has to prove each call. Zeno has no
program for that in a release yet.
[`measure-call.sh`](header-proving/measure-call.sh) builds one that does the
parts that cost the most. The pinned executor writes down what each call of the
cost test reads, writes and returns. The
[program](header-proving/call/src/lib.rs) then runs the call again in SP1, from
the root of a state with 100,000 other values and a proof of each value that the
call needs. It runs the contract in
[wasmi](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/research/proving/R14-wasmi-runtime-configuration.md),
the interpreter that Zeno has chosen. Each of some 150 recorded calls ends there
with the same gas, the same result and the same new root as in the executor,
which uses another interpreter.

| Call | Gas | Units | Units for a further one | Units for each gas of it | Steps of it |
| --- | ---: | ---: | ---: | ---: | ---: |
| `tick` | 810,790 | 15.5 million | 1.5 million | 13 | 29,986 |
| `fill` | 969,767 | 16.4 million | 2.3 million | 15 | 41,528 |
| `authorize` | 815,790 | 16.0 million | 2.1 million | 18 | 48,668 |
| `relay` with a block, and a step of the root | 1,004,510 | 17.8 million | 3.6 million | 13 | 83,445 |
| `relay` with four blocks, and four steps of the root | 1,517,838 | 23.5 million | 9.3 million | 13 | 225,219 |
| `register` | 1,450,132 | 24.3 million | 10.1 million | 14 | 321,008 |
| `register` in a block with 14 levels and a coinbase of 2,816 bytes | 1,765,983 | 28.3 million | 14.2 million | 14 | 473,534 |
| `refund` | 1,458,156 | 24.1 million | 10.0 million | 13 | 318,516 |
| `refund` in a block with 14 levels and a coinbase of 1.9 KB | 1,703,389 | 27.4 million | 13.2 million | 13 | 436,739 |

A unit is SP1's own measure of the work. The third column has the whole proof of
one call. Of that, some 14 million go into the module: the interpreter checks
and translates its 70 KB, counters of gas included. A batch does that once for
all of its calls, so the fourth column has what one more call in the same proof
takes, and the fifth one divides that by the gas that is not for loading the
module.
[Run at `700827d`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52063310383/job/160981116048)

The gas does not tell what a proof costs. The interpreter turns the module into
operators of its own, and a step through one of them takes about 27 units,
whether it does the work of one of the module's operators or of four. A
[copy of it](header-proving/count_steps.py) counts these steps. Two things make
more of them than the gas says:

- Zeno puts counters into every module. They take 8 steps for each block of code
  and 22 more for each call of a function, which is two thirds of a `tick` and a
  quarter of a `refund`. So loops and small functions cost more than what they
  do.
- The interpreter keeps the last result at hand. One that has to wait for
  another result is put away first, which is a step of its own.

Until 26 December 2026 the contract was written for the gas alone, and a
`refund` took [14.6 million
units](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51944443370/job/160602155574)
in 465,295 steps. Now SHA-256 goes through its terms in the interpreter's order,
the block of padding after each Merkle node has its schedule in a table, and
copies, records and sums take fewer loops. That saves a third of a `refund` and
a `register` and a quarter of a `relay`, and each of them takes less gas as
well. Only an `authorize` takes a little more, since the module has grown by 1.7
KB.

The table is still a warning. Zeno wants a unit of gas to stand for [at most six
units](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/research/proving/R2-wasm-proving-cost.md)
of work, and the starting values of its table come from a measurement of other
code, where the typical one took about five. This contract takes 13 to 18. If
the final table makes up for that, a `relay` of a block takes 1.3 million gas
and still fits an input, but a `refund` and a `register` take 2.4 million and do
not. More than half of their work is SHA-256. SP1 has a circuit for it, so they
would fit if the domain offered a function for it. Without one, a call before
them would have to bring the coinbase with its branch. By the same figures even
that is not enough in a block with 14 levels. Zeno has been
[asked](https://github.com/Zeno-L2/zeno-executor/issues/7).

One call has really been proven, a `tick` of 16.6 million units. That took 2,250
seconds on a machine with four CPUs and 16 GB, and the proof verified.
[Run at `c09d535`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51938045242/job/160582056640)

## What a forgery costs

With mainnet's rules a deposit and its refund wait for 144 blocks and six hours.
The depositor can take the bitcoin back alone 1,008 blocks after its funding, a
week, of which the deposit takes about 180. Until 25 December 2026 these rules
had the fixture's six blocks, so the bitcoin could go back before the vault even
took the deposit. Now the module does not build unless the payout has at least
as long as the deposit takes. The model of [Racing the
delays](registrar-spv.md#racing-the-delays) prices what a miner captures with a
private branch:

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

## Room for the blocks to come

The storage quota needed a remedy of its own. A contract holds only as many
bytes as somebody has bought for it, and a call that needs more fails as a
whole. Until December 2026 anyone could use this vault's quota up with small
deposits that come back. From then on every call with a public block failed,
while a miner could buy just the bytes that the calls with a private branch
needed. The prices above would not have held. Now the contract keeps room in
leaves of zeros, 208 bytes for each block to come. A block's leaves come out of
that room and go back into it, so the call as a whole needs no quota. The vault
takes a deposit only while it has room for 2,500 blocks, as many as can come in
the two weeks for which Settlement may be closed, and the private branch that a
miner may have by then. It takes a fee with the deposit that has to cover what
that one's storage costs. A
[test](contract-light-client/src/tests.rs) uses the quota up and then lets the
public chain take the lead back from a private branch, and the deposit goes back
to its owner. In a third of the random worlds below the quota is used up too.

## How it fits an input

Four things made it fit:

- The client's state. An ordinary block touches five values, and no input works
  for a whole branch.
- Hashing and dividing. The `sha2` crate takes about 15,300 gas of the new table
  for each block of 64 bytes, at the settings that the SDK fixes, and the
  verifier's plain division a step for each of 256 bits. With its feature `lean`
  the verifier has code of its own for both, and a block takes 5,100, or 3,700
  if it is the padding after a Merkle node.
  `contract-spv` keeps the crate, so its module stays the recorded one.
- Copying. The compiler's own functions for it take 3 KB of the module, which
  every call pays for, and are made for long stretches. The contract has
  [small ones](contract-light-client/src/memory.rs) instead, which save some
  seven percent of the dearest input.
- Values longer than 32 bytes. The runtime takes up to 16 KiB in one, and the
  SDK stores no more than 32 bytes. A
  [patch](contract-light-client/harness/zeno-contract-values.patch) adds
  functions for longer ones, since each value costs a proof of its own.

## What speaks for the runtime

What speaks for a client in the runtime all the same:

- Proving costs more. A block takes 3.6 million units here and four in one call
  9.3 million, [besides the module](#what-proving-a-call-costs), where the
  runtime's client takes 466,000 for each. On Zeno's [reference
  machine](https://github.com/Zeno-L2/zeno-docs/blob/7bedf539165d426e3fa6d96a7e6bde64d0411888/research/proving/R2-wasm-proving-cost.md)
  the core proofs of a day would take over three hours instead of forty minutes,
  and over eight if each input has a batch of its own.
- Three quarters of a `tick` go into loading the module, which has 55 KB. Every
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
  A coinbase as long as a block allows takes 125 calls of 1.58 million gas each,
  so a miner can no longer lock a deposit in custody. A deposit has no such way,
  since it comes with the proof of its funding. Beside a coinbase of more than
  2,816 bytes the owner's program registers none, and the depositor takes the
  bitcoin back with the CSV refund. The largest
  [coinbase measured](registrar-spv.md#open-items) has 2,379 bytes. `contract-spv` takes up to
  65,535 bytes in a call in chunks.

## Its programs, and what the tests found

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
only while no refund can come first. The program around it also waits until the
authorization lies an hour deep in Zenon's chain.

Under the new table the runtime charges for the contract's quota leaf after the
call, and the input's gas has to cover that as well. Where many branches have
blocks at the same heights, one block and the root's steps can need more than an
input has together. In the contract's random worlds a single block did, and fit
once a tick had moved the root. So after a piece that needs too much gas the
relayer sends half as many blocks, and ticks right before a single one, one at
first and then twice as many.

## What is not shown yet

The gas is what the new table's starting values give. They are not final, no
release has them, and [what a proof takes](#what-proving-a-call-costs) says that
some of them are too low for this contract. No proof covers what the runtime
does besides the contract, such as paying the deposit out. The contract has [run
on the devnet](spv-devnet-runs.md#the-vault-on-a-light-client) with its relayer
and its depositor's programs, through a heavier branch that confirmed the refund
again. It is a prototype that nobody has audited.
