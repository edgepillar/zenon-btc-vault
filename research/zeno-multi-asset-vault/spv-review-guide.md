# Reviewing the SPV-checked vault

**This is the older one of two vaults.** A review helps more at the
[vault on a light client](contract-light-client/README.md#what-has-to-hold),
which takes its place. Its page lists its rules with their code and tests in the
same way. Both vaults rest on the same verifier.

This page is for someone who reads the [SPV-checked
vault](contract-spv/src/lib.rs) for the first time, to find what is wrong with
it. It says what to read, which rules have to hold, where the code and the tests
for each rule are, how to run them, and what is already known. The [design
note](registrar-spv.md) gives the reasons.

No independent audit of the contract exists. Since 21 December 2026 it takes no
new features, so that it can be reviewed as it stands. It is a regtest fixture
and has never held real funds, so a finding can go straight into an issue of
this repository.

## What to read

| Part | Lines | What depends on it |
| --- | ---: | --- |
| The contract, [`contract-spv/src/lib.rs`](contract-spv/src/lib.rs) | 1,700 | Every deposit |
| The verifier, [`vault-spv/src`](vault-spv/src/lib.rs) | 2,000 | Which headers and proofs the contract believes |
| The build, [`check.sh`](contract-spv/check.sh), [`upstream.sh`](upstream.sh) and four [patches](contract-spv/harness) | 600 | Which code runs. One patch, [`zeno-contract-payload.patch`](contract-spv/harness/zeno-contract-payload.patch), is part of the module, and the others only serve the tests |
| The relayer, [`spv-relayer.ts`](spv-relayer.ts), [`spv-relayer-service.ts`](spv-relayer-service.ts), [`spv-client.ts`](spv-client.ts), [`spv-account.ts`](spv-account.ts), [`spv_relayer.py`](../../vault_evidence/spv_relayer.py), [`spv_evidence.py`](../../vault_evidence/spv_evidence.py) and [`spv_alert.py`](../../vault_evidence/spv_alert.py) | 3,000 | Whether the public chain reaches the vault in time. It never holds a deposit |
| The owner's programs, [`spv-deposit.ts`](spv-deposit.ts), [`spv-refund.ts`](spv-refund.ts), [`spv-owner.ts`](spv-owner.ts), [`spv_deposit.py`](../../vault_evidence/spv_deposit.py), [`spv_refund.py`](../../vault_evidence/spv_refund.py), [`spv_owner.py`](../../vault_evidence/spv_owner.py) and [`taproot.py`](../../vault_evidence/taproot.py) | 1,200 | Whether an owner deposits into the right vault, can take the bitcoin back, and gets the deposit back without knowing these rules. They sign with the owner's Zenon key |
| The prices, [`race.py`](delay-race/race.py) | 350 | The depth and the delays that a deployment picks |

In the design note, start with [Evidence for each
call](registrar-spv.md#evidence-for-each-call), [SPV-checked
vault](registrar-spv.md#spv-checked-vault) and [What remains
trusted](registrar-spv.md#what-remains-trusted).

## How a deposit moves

1. The depositor funds a Taproot output on Bitcoin. The same transaction commits
   to the depositor's Zenon account, the asset, the amount, the chain and this
   contract. Anyone can prove it to the vault with `admit_funding`, for a fee.
2. The depositor deposits the asset with `register`. With `authorize` it allows
   the payout of the bitcoin, once.
3. If no payout comes, the depositor takes the bitcoin back after the CSV delay
   and proves that with `record_bitcoin_refund`. This closes the payout for
   good.
4. `claim_refund` starts a delay. After it, `approve_refund_delivery` returns
   the deposit to the account that the funding named.
5. If a longer chain drops the refund's block, anyone can put the refund on hold
   with `hold_bitcoin_refund`. `reanchor_bitcoin_refund` or
   `replace_bitcoin_refund` then proves it again, and the owner claims again.
6. Meanwhile relayers move the checkpoint, from which every header chain starts.
   `advance_checkpoint` proposes a block and `finalize_checkpoint` takes it
   after a delay, unless a heavier chain without that block came in between.

Each call that proves a block above the checkpoint has a second form for a block
that the checkpoint has passed, such as `approve_final_refund_delivery`. Only
the owner registers, authorizes, records and claims. Everything else is open to
anyone.

## What has to hold

1. **A deposit leaves once, whole, and only to the account that its funding
   names.**
   - Code: `admission_commitment`, `deliverable_refund`, `deliver`.
   - Tests: `spv_evidence_replaces_each_registrar_attestation`,
     `a_claim_that_was_not_delivered_in_time_is_made_again`.
2. **A deposit leaves only if the public Bitcoin chain holds a refund of its
   funding output.**
   - Code: `approve_refund_delivery`, `approve_final_refund_delivery`,
     `presented`, `finalized`, `check_csv_refund`.
   - Tests: `a_refund_that_the_public_chain_does_not_hold_is_never_delivered`,
     `a_claim_on_an_overtaken_branch_waits_a_whole_delay_once_it_returns`,
     `a_tie_at_the_edge_cannot_deliver_as_the_checkpoint_moves`,
     `a_recent_delivery_proves_the_refund_in_its_anchor`.
3. **The checkpoint and every hash that the vault keeps belong to the public
   chain.**
   - Code: `accept`, `advance_checkpoint`, `finalize_checkpoint`.
   - Tests: `whatever_others_present_the_checkpoint_follows_the_public_chain`,
     `a_heavier_chain_replaces_a_checkpoint_proposed_on_a_private_branch`,
     `a_finalization_that_comes_too_late_starts_a_second_delay`.
4. **Nobody can hold the checkpoint back, whatever they propose.**
   - Code: `advance_checkpoint`, `accept`, `finalize_checkpoint`.
   - Tests: `no_proposal_on_a_chain_removes_another`,
     `at_most_eight_proposals_wait_at_once`,
     `a_tie_at_the_edge_does_not_stop_the_checkpoint`,
     `a_late_proposal_becomes_the_checkpoint_after_a_second_delay`.
5. **An honest owner gets its deposit back, whatever others present.**
   - Code: `put_on_hold`, `held_refund`, `record_refund`, `claim_refund`.
   - Tests: `an_honest_depositor_gets_its_refund`,
     `a_hold_cancels_a_claim_and_the_replacement_is_claimed_again`,
     `an_anchor_orphaned_below_the_checkpoint_is_held_and_reanchored`,
     `a_held_refund_is_replaced_below_the_checkpoint`.
6. **A funding output backs one vault, in one contract, on one chain.**
   - Code: `admit`, `admission_commitment`.
   - Tests: `another_deployment_refuses_the_funding`,
     `two_vaults_authorize_only_their_recorded_terms_once`.
7. **A chain counts only with the work and the times that Bitcoin asks for.**
   The [differences from Bitcoin Core](registrar-spv.md#header-chain) are
   listed.
   - Code: `HeaderChain::verify`, `check_time`, `check_fork_choice`,
     `depth_at_checkpoint`.
   - Tests: `verifies_the_pinned_mainnet_range_and_its_first_difficulty_change`,
     `retargets_as_rust_bitcoin_does`,
     `a_difficulty_drop_above_the_checkpoint_asks_for_more_blocks`,
     `a_header_not_after_the_checkpoint_median_time_past_is_refused`.
8. **A proof shows a transaction that its block holds, as a leaf of the block's
   tree.**
   - Code: `verify_transaction`, `verify_witness`.
   - Tests: `refuses_a_transaction_below_a_sixty_four_byte_leaf`,
     `accepts_a_csv_refund_through_the_witness_commitment`,
     `bitcoin_core_blocks_carry_a_vault_through_a_reorg_to_delivery`.
9. **A vault whose storage quota is used up still follows the public chain.**
   - Code: `save_proposed`, `reserve`, `take_fee`.
   - Tests: `a_drained_quota_still_takes_a_presented_chain`,
     `a_drained_quota_past_the_edge_still_takes_the_public_chain`,
     `each_call_needs_the_quota_that_the_relayer_counts`.

These rules assume that one honest relayer answers within the delays, that no
miner has more of the hashrate than the depth and the delays price in, that the
first checkpoint is right, and that Settlement and its executor work as they did
at the pinned revisions.

## Where another opinion helps most

- **The delays together.** A proposal waits, may wait again, and may lie beside
  seven others. A delivery waits after its claim, after a move of the checkpoint
  and after a reorganization. The random worlds look for an order of calls that
  gets around them, but they try only what they were written to try.
- **The edge of a call.** Every special rule for a chain of `MAX_HEADERS` exists
  because nobody can present a longer one.
- **The price of an attack.** `race.py` assumes relayers that answer at once and
  a miner whose share stays the same.
- **The module's memory.** The runtime writes a call at address 0, where the SDK
  keeps its stack. The patch makes room for 96 KiB, and the hashes of the
  headers lie in static memory, which the contract reaches with `unsafe`.
- **What the vault expects from Settlement.** How it takes a call in chunks,
  what it refuses while a domain is paused, and when another executor may step
  in were read from its source.

## What was found before

Reviews and tests of the contract led to these changes. They show where mistakes
were easy to make.

| What could happen | Fixed in |
| --- | --- |
| Forged header times made the next blocks up to four times easier or harder to mine | [#112](https://github.com/edgepillar/zenon-btc-vault/pull/112), [#154](https://github.com/edgepillar/zenon-btc-vault/pull/154) |
| A proof one level too deep proved a transaction that no block holds | [#134](https://github.com/edgepillar/zenon-btc-vault/pull/134) |
| A claim stood in the way of a refund that had confirmed with a higher fee, and the deposit stayed in the vault | [#136](https://github.com/edgepillar/zenon-btc-vault/pull/136) |
| Short or late proposals held the checkpoint back | [#138](https://github.com/edgepillar/zenon-btc-vault/pull/138) to [#144](https://github.com/edgepillar/zenon-btc-vault/pull/144) |
| A tie at the edge of a call stopped the checkpoint, or paid a forged refund as it moved | [#149](https://github.com/edgepillar/zenon-btc-vault/pull/149), [#152](https://github.com/edgepillar/zenon-btc-vault/pull/152) |
| A branch that a relayer had overtaken could pay a forged refund as soon as it led again | [#158](https://github.com/edgepillar/zenon-btc-vault/pull/158) |
| Anyone could record a refund from a private branch and close an owner's payout | [#161](https://github.com/edgepillar/zenon-btc-vault/pull/161) |
| Once somebody had used up the storage quota, the relayers' answers failed | [#161](https://github.com/edgepillar/zenon-btc-vault/pull/161), [#169](https://github.com/edgepillar/zenon-btc-vault/pull/169) |
| A proposal or a claim from just before a pause counted right after it | [#248](https://github.com/edgepillar/zenon-btc-vault/pull/248) |

[What remains open](registrar-spv.md#open-items) lists the known limits: among
others a private branch that is the first to reach the edge of a call, recent
deliveries that a miner can put off, miners with half of the hashrate, and the
gas of the
[domains with validity proofs](registrar-spv.md#a-domain-with-validity-proofs)
that Zeno plans for its mainnet.

## How to run it

The build needs Go 1.27.5, Rust 1.99.1 with the target `wasm32v1-none`, Python
3.12 or later and the network, from which it takes the pinned sources. The
relayer also needs Node 24. Run everything from the root of the repository.

This builds the module, compares its hash with
[`code-hash.txt`](contract-spv/code-hash.txt), and runs the contract's tests and
six random worlds of each kind:

```bash
bash research/zeno-multi-asset-vault/contract-spv/check.sh /path/to/work
```

`RANDOM_FIRST=700 RANDOM_WORLDS=1` before it plays world 700 only, and always
the same way. A changed contract needs its new hash in `code-hash.txt`, which
the script prints.

The relayer's own code and the owner's decisions, in worlds where nodes fail and
Settlement pauses:

```bash
python3 -B -m tests.spv_vault_world /path/to/work/zeno-exec \
  /path/to/work/sdk/examples/multi_asset_vault_spv --worlds 10
```

```bash
python3 -B -m tests.spv_refund_world /path/to/work/zeno-exec \
  /path/to/work/sdk/examples/multi_asset_vault_spv --worlds 10
```

The verifier's tests, and the prices of the attack:

```bash
cd research/zeno-multi-asset-vault/vault-spv && cargo test --locked
```

```bash
python3 research/zeno-multi-asset-vault/delay-race/race.py
```

The repository's workflows run all of this for every change. The job `spv-vault`
of the [checks](../../.github/workflows/zeno-checks.yml) also plays 22,300
blocks of mainnet against the contract, with mainnet's rules. The [devnet
workflow](../../.github/workflows/spv-devnet.yml) runs the vault, its relayer
and Bitcoin Core on an isolated Zeno devnet, in about two hours.
