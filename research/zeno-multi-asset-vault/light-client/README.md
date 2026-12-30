# A Bitcoin light client for a domain's runtime

This crate follows Bitcoin's chain from its headers, inside the state of a Zeno
domain. A contract can then ask whether a block of the best chain holds a
transaction, and for how long that block has been so deep. It has no `std` and
no `unsafe` code, and it checks headers and proofs with the vault's verifier,
[`vault-spv`](../vault-spv/src/lib.rs).

It is a prototype and no part of Zeno. No domain runs it, and nobody has audited
it. The [design note](../light-vault-design.md#the-light-client) says
why a vault on a domain with validity proofs needs it and what it costs to
prove. A contract can also
[hold the client itself](../light-vault-design.md#the-vault),
which costs more but needs nothing of the domain.

## How a domain would use it

- `LightClient::new` puts a client into the domain's state. It trusts one block,
  the root, and the times of that block's ten ancestors. Whoever starts the
  domain has to check that block against nodes of their own.
- `relay` takes compact headers from anyone, on top of any block that the client
  knows, together with the time and the height of the input's Momentum.
- `tick` keeps the client's clock running between two blocks. Once within
  `patience` is enough, such as once in every batch. It touches two values, and
  two more for each block that the root passes.
- `transaction` and `witness` prove a transaction in a block of the best chain.
  They take whole headers from that block up to one whose hash the client has,
  which is the block itself from the root on. `deep_for` says for how long the
  block has been so deep. The [example of a vault](tests/vault.rs) admits a
  deposit and delivers a refund with these.

`Rules` holds what a domain has to choose:

| Rule | Meaning |
| --- | --- |
| `depth` | How deep a block must be for the root to pass it |
| `delay` | For how many Momentums it must have been so deep |
| `patience` | The most that the clock moves between two inputs. It has to be small against `delay` |
| `steps` | How many blocks the root passes at most in one input |
| `kept` | Below the root the client keeps the hash of each block whose height is a multiple of this |

The note prices [the race](../registrar-spv.md#racing-the-delays) that a miner
with a private branch has to win.

## What has to hold

1. **A header counts only if Bitcoin Core would take it.** It extends a known
   block, has the bits of the difficulty rule and the work for them, a time that
   Bitcoin allows and a version of at least 4.
   - Code: `relay`, `HeaderChain::verify`, `median_time`.
   - Tests: `the_client_agrees_with_bitcoin_core`,
     `a_header_keeps_bitcoins_bounds_on_time`,
     `a_header_keeps_the_bound_on_time_across_inputs`,
     `a_header_needs_a_version_of_today`,
     `a_client_with_a_later_root_keeps_the_same_bounds`.
2. **The best chain is the one with the most work, and the first of equals.** A
   heavier branch may arrive in pieces, in any order that keeps parents first.
   - Code: `accept`, `lead`, `leave`, `best`.
   - Tests: `the_client_agrees_with_a_plain_model`,
     `the_client_takes_the_side_that_mainnet_took`,
     `the_first_of_two_equal_branches_stays`,
     `a_shorter_branch_with_more_work_leads`.
3. **Depth counts work.** So many blocks must carry the work of as many at the
   root's difficulty, so cheap blocks after a fall of the difficulty do not
   confirm sooner.
   - Code: `deep_for`, `since`, `work_of`.
   - Tests: `light_blocks_count_from_the_one_that_brings_the_work`,
     `heavy_blocks_count_once_each`,
     `easier_blocks_count_for_less_until_the_root_passes_the_retarget`,
     `the_search_finds_what_a_walk_finds`.
4. **Time counts only as far as others could answer in it.** A block that joins
   the best chain starts at zero, and a pause of any length adds `patience` at
   most.
   - Code: `tick`, `best`.
   - Tests: `a_pause_gives_a_private_branch_no_time`,
     `a_private_branch_settles_only_if_it_keeps_up_for_the_whole_delay`.
5. **The root moves by the same rule and never back.** Nobody can go on with a
   branch from below it, and nothing of one stays in the state once the root has
   passed its heights.
   - Code: `settle`, `pass`, `keep`, `place`.
   - Tests: `a_private_branch_waits_until_the_public_chain_can_answer`,
     `nothing_stays_of_a_longer_branch_that_the_root_passes`,
     `a_parent_lies_at_its_height`.
6. **No input works for a whole branch.** A domain bounds what an input may
   cost, and each value that one touches costs a proof more than ten times as
   much as a header. An ordinary block touches five values at any depth, and up
   to ten until the root has passed a fall of the difficulty. Another branch
   takes the lead by a change in the head, and the root moves by a few blocks in
   each input. A client to which nobody has relayed for weeks can catch up, since
   its root's steps cost no more then.
   - Code: `lead`, `leave`, `settle`, `since`.
   - Tests: `no_input_works_for_a_whole_branch`,
     `an_ordinary_block_touches_five_values_at_any_depth`,
     `a_fall_of_the_difficulty_costs_an_input_few_values`,
     `a_root_far_behind_costs_an_input_few_values`,
     `the_search_ends_soon_whatever_the_blocks_weigh`.

## Known limits

- It sees headers only. A block with invalid transactions counts as long as its
  work does, as in every light client.
- It sees only what somebody relays, so one honest relayer has to show the
  public chain within the delay. Nothing pays relayers yet.
- Several pauses of Settlement in a row, with less time between them than a
  relayer needs, each give a private branch `patience`.
- No depth stops a miner with more than half of the hashrate.
- For every height at which a competing block arrived first, a branch costs one
  more value when it takes the lead. Each such block needs a real block's work.
- One hash for every `kept` final blocks stays in the state for good, some 6,600
  a year for 8. A proof from another block carries up to `kept` headers.
- It knows mainnet from block 388,381 on, where versions below 4 ended, and
  regtest. With the feature `signet` it also knows the public Signet, but not
  whether Signet's signers made a block. Such a block takes so little work that
  anybody can forge one. The rules of the testnets are missing.
- One input takes fewer than 2,016 headers.

## Running the tests

```sh
cargo test --release --locked
```

`WORLDS` and `RACES` set how many random worlds and races run, and `FIRST` the
first of them. CI runs 2,000 worlds and 1,000 races with every change, always
the same ones. On 30 December 2026 another 12.8 million worlds and 4.8 million
races
[passed](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52767459568)
on sixteen machines.

The comparison with Bitcoin Core needs a node's answers. From the root of the
repository:

```sh
python3 -B -m tests.regtest_light_client_core path/to/empty-directory path/to/bitcoind answers.txt
CORE_ANSWERS="$PWD/answers.txt" cargo test --release --locked \
  --manifest-path research/zeno-multi-asset-vault/light-client/Cargo.toml -- --include-ignored
```

[`measure.sh`](../header-proving/measure.sh) runs the client in SP1, with its
state in a [tree](../state-tree/src/lib.rs) of the format that Zeno has
specified for its next phase.
