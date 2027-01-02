# A vault that holds a Bitcoin light client

This contract takes a deposit of ZNN or QSR for a Bitcoin output and pays it
back once Bitcoin has confirmed the output's refund. It checks both itself, with
the [light client](../light-client/README.md) that it keeps in its own storage.
Every call fits the 2 million gas that Zeno's specification gives an input on
mainnet, at the starting values of a gas table that is not final.

If the bitcoin goes to the agreed recipient instead, the vault keeps the deposit
for good. No refund can be proven any more, and no other call pays a deposit to
anybody.

It is a prototype that nobody has audited. The
[design note](../light-vault-design.md) has the
costs and compares it with the vault in [`contract-spv`](../contract-spv). It
has [run on the devnet](../spv-devnet-runs.md#the-vault-on-a-light-client) with
the programs below, and its client has followed the
[public Signet](../spv-devnet-runs.md#on-the-public-signet).

This page is for several readers, and none of them needs all of it:

| Whoever | Reads |
| --- | --- |
| reviews the contract | [Its calls](#its-calls), [the room](#room-for-the-blocks-to-come), [what has to hold](#what-has-to-hold), [the known limits](#known-limits) and [the tests](#running-the-tests) |
| deploys a vault | [Your nodes](#your-nodes), [before a deployment](#before-a-deployment), [the programs](#installing-the-programs) and [deploying](#deploying-the-vault) |
| runs its relayer | [Your nodes](#your-nodes), [the programs](#installing-the-programs), [running a relayer](#running-a-relayer) and [its alerts](#what-its-alerts-ask-for) |
| makes a deposit | [The known limits](#known-limits) first, then [your nodes](#your-nodes), [the programs](#installing-the-programs), [sharing the release's key](#sharing-the-releases-key), [a deposit and its refund](#a-deposit-and-its-refund) and [watching from outside](#watching-from-outside) |
| signs payouts | [Your nodes](#your-nodes), [the programs](#installing-the-programs), [sharing the release's key](#sharing-the-releases-key) and [a payout](#a-payout) |

## Its calls

| Call | Who | What it does |
| --- | --- | --- |
| `relay` | Anyone | Hands over a few headers on top of any block that the client knows |
| `tick` | Anyone | Keeps the client's clock running while no block comes |
| `fill` | Anyone | Makes [room for blocks to come](#room-for-the-blocks-to-come), out of the storage quota that is left |
| `register` | Depositor | Takes the attached deposit, less a fee, with the proof of the Bitcoin output |
| `authorize` | Depositor | Issues the vault's one authorization, for a [payout](#a-payout) of the bitcoin |
| `coinbase` | Depositor | Takes the coinbase of the refund's block in pieces, before a `refund` whose proof leaves it out |
| `refund` | Depositor | Pays the deposit back, with the proof of the output's refund and its witness |

The Bitcoin output commits to the contract, the depositor, the deposit, the
bitcoin and its recipient. The deposit and the bitcoin are two amounts, so the
parties agree on how much of one stands for the other. A proof starts with the
whole headers from the transaction's block up to one whose hash the client has.
From the client's root on that is the block itself. The proof carries the
block's coinbase without its witness. A coinbase too long for that comes with
`coinbase` first, in pieces of up to 7,936 bytes, and the vault keeps SHA-256's
state between two of them.
[`light_relayer.py`](../../../vault_evidence/light_relayer.py) builds these
proofs and decides what a relayer sends.

The fixture has [regtest's rules](src/regtest.rs). The feature `mainnet` has
[mainnet's](src/mainnet.rs), with a real block as the client's root. The feature
`signet` has [short ones](src/signet.rs) for a test on the public Signet, where
anybody can forge blocks.

## Room for the blocks to come

A contract holds no more bytes than somebody has bought for it as storage quota,
and a call that needs more fails. Anyone can use the quota up, for one with
small deposits that come back. Without a remedy a miner could then show a
private branch, buying just the bytes that its own calls need, while every call
with the public chain fails.

So the contract keeps room. What a block takes comes out of the room, and what
the client drops once its root has passed goes back into it. The runtime counts
the difference that a call makes, which is then none. The room lies in leaves of
zeros, and the head says how much there is. `fill` adds 4,096 bytes to it, and
the relayer calls that while no block waits.

The module's `ROOM` says for how many blocks. With mainnet's rules that is
2,500. Settlement's administrator can pause a domain for a week and then all of
them for another, so nobody may be able to make a call for two weeks. All miners
together find some 2,016 blocks in that time, and one with 45 percent of the
hashrate can have kept back some 470 before it that leave the chain above the
client's root. The vault keeps up to a quarter more, and takes no deposit while
it has less.

A deposit pays a fee for the storage that it takes, and takes all of it at once,
260 bytes. So using up the quota costs at least what buying it back does, if a
deployment sets the fee at its domain's price. And no later call of the
depositor needs more quota: the deposit comes back even when none is left.

## What has to hold

1. **The client in the contract is the client.** It keeps the same values, byte
   for byte, as the same client beside it, and starts from the pinned block.
   - Code: `relay`, `tick`, `client`, `get`, `save`.
   - Tests: `the_contract_runs_the_client_in_random_worlds`,
     `the_contract_follows_mainnet`, `the_contract_follows_signet`,
     `the_root_is_regtests_genesis_block`.
2. **A deposit needs its output.** Bitcoin must have settled an output that
   commits to the caller, the asset, the amount and the recipient. Each output
   takes one deposit, and nothing of one counts for another.
   - Code: `register`, `settled`, `check_funding`, `key`.
   - Tests: `a_deposit_needs_a_settled_funding_output_with_its_terms`,
     `two_deposits_in_both_coins_are_apart`.
3. **A vault authorizes once.** Only its depositor gets the authorization, under
   the terms of the deposit and before a refund.
   - Code: `authorize`, `load`.
   - Tests: `a_vault_authorizes_once`, `a_refund_ends_an_authorization`.
4. **Only the output's refund pays back.** The transaction must spend the output
   through the depositor's leaf. The deposit goes to the depositor, whole and
   once.
   - Code: `refund`, `check_csv_refund`, `csv_leaf`.
   - Tests: `one_call_pays_the_deposit_back`,
     `other_evidence_pays_nothing_back`,
     `every_delay_is_written_as_rust_bitcoin_does`,
     `a_refund_from_bitcoin_core_after_a_week_counts`.
5. **Only a settled refund pays back.** Its block must have been so deep in the
   client's best chain for so long that others could have shown a heavier one.
   - Code: `settled`, `deep_for`, `linked`.
   - Tests: `only_the_leading_chain_pays_back`,
     `a_block_below_the_root_needs_the_headers_up_to_a_kept_one`.
6. **No call needs more gas than an input has.** That holds over mainnet's
   blocks, after a fall of the difficulty and for a refund in as large a block
   as a sample of mainnet has, and also once the client lies weeks behind. A
   coinbase of any length that a block allows comes in pieces, and one header
   always fits once the root has no more steps to make.
   - Code: `relay`, `settle`, `since`, `coinbase`, `absorb`.
   - Tests: `the_contract_follows_mainnet`,
     `the_contract_catches_up_from_far_behind`, `what_each_call_costs`,
     `a_long_coinbase_comes_in_pieces`,
     `the_contract_runs_the_client_in_random_worlds`.
7. **Pieces make one coinbase.** Each piece goes on where the last one ended,
   and only a whole coinbase that proves its branch to the block counts. The
   reading takes the same transactions as the whole proof, cut at any byte.
   - Code: `coinbase`, `start`, `read`, `witness_under`, `same_tree`.
   - Tests: `pieces_go_on_where_the_last_one_ended`,
     `every_cut_reads_the_same_coinbase`, `only_a_whole_coinbase_counts`,
     `a_witness_is_proven_under_the_coinbase_of_its_block`,
     `every_transaction_of_a_block_is_proven_and_no_other`,
     `a_branch_deeper_than_the_coinbases_is_refused`,
     `a_transaction_of_sixty_four_bytes_is_refused_in_either_form`.
8. **A used-up storage quota keeps neither the public chain out nor a deposit
   in.** While there is room, no `relay`, `tick`, `authorize`, `coinbase` or
   `refund` takes more quota than it gives back. The vault takes no deposit
   without that room, and none without its fee.
   - Code: `Written::save`, `resize`, `fill`, `register`, `Vault::save`.
   - Tests: `a_used_up_quota_still_takes_the_public_chain_and_pays_back`,
     `a_deposit_needs_room_for_the_blocks_to_come`,
     `the_contract_runs_the_client_in_random_worlds`.

In [random worlds](../../../tests/light_vault_world.py) the loops and the
decisions of a relayer and of an owner run against the contract, with a miner
who forges a refund, pauses, a node that lags, a proven state that lies minutes
behind, and now and then a second relayer. In a third of them somebody has used
up the storage quota, but for the room. In half of them a relayer has a small
[budget](#running-a-relayer) for a day's gas and may spend it, and then an
answer to the miner has to come as soon as in the others. In half of them
another branch also takes the place of the node's last blocks now and then, even
in the middle of a decision. In a third the programs' machine is slow, and each
answer takes three times as long. The forger is paid only where, during the
contract's whole delay, the public chain never led for longer than the relayer
needs to answer. That time counts from the end of the last pause, since nobody
can hand over the blocks that come in one. The owner's calls go out when the
decision says so, and the contract has to take them then. In half of the worlds
the domain's executor is down now and then, for up to five hours. No block and
no call of the owner may go twice because of that. CI plays 45 of these worlds
with every change, and 2,500 others on request.

Regtest's rules are small ones, with a refund after seven blocks and ten
minutes. So the same worlds also run with mainnet's: the trial module takes [its
depths, delays and room](harness/mainnet_sizes.py) on blocks that cost no work,
and the programs take the configurations below. There a forger's branch has to
grow for a day and lead for six hours. The miner has between half and six fifths
of the public chain's hashrate, and pauses and outages last up to two days. CI
plays 300 of these on request.

Another [test](../../../tests/light_vault_history.py) plays ten weeks of
mainnet's own blocks with the [configuration below](#running-a-relayer) and the
least storage quota that the [next section](#before-a-deployment) asks for. The
relayer comes when the client is four days behind. Then nobody relays for five
weeks and later for two days, and Settlement is closed for two weeks. At last
the domain's executor is down for four days, in which the relayer makes 163
calls. After the five weeks the client has to be level with the network within
two days, and else within four hours. Its clock may not stand meanwhile, and in
the end the vault has to take deposits. The operator hears of the pause, the
outage and the budget of the days after the five weeks, and of nothing else. In
a second run the client is three weeks behind, in a vault with storage for 1,200
blocks. None of the relayer's calls may fail there, and it is level after a day
and an hour. CI plays blocks of 2021 with every change and others on request. On
28 December 2026 the test also held for the 24,462 blocks from height 957,600 up
to that day's tip, at the end of which the difficulty fell twice
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52387669555/job/162044082643)).

An owner's payment or refund shares its block with thousands of transactions of
others, and the program has to read all of them to prove one. A third
[test](../../../tests/mainnet_blocks.py) takes whole blocks of mainnet's, makes
the evidence for some transactions of each as the owner's programs do, and has
the [contract's verifier](../vault-spv/examples/check_proofs.rs) check it. On 27
December 2026 it took all 739 proofs from 18 blocks, among them one with a
transaction of almost four megabytes and one with 11,295 transactions
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52129090468/job/161191462458)).
CI does that on request.

The parts that move the owner's money run in random worlds of their own, where
answers get lost and the program is killed and started again:

- [Each call of an account](../spv-account.test.ts) has to land once and in its
  order, while the price of plasma moves, the node may take an older version of
  a block than the last one, and longer chains replace the Momentums that the
  blocks name.
- [A deposit's ZNN or QSR](../light-owner.test.ts) may never go out while an
  earlier call for it is still on its way or has worked, also where Settlement
  refuses a call, the vault reverts one, or the state that the program sees is
  an old one. In [another world](../light-account.test.ts) two programs of one
  account run at once, for two deposits or for the same one, and longer chains
  replace Zenon's newest Momentums.
- [The bitcoin](../../../tests/light_wallet_world.py) is paid, paid out and
  taken back with wallets of Bitcoin Core, while blocks come and go, the wallet
  pays for other things, transactions lose their coins and the node starts
  again. Most of that also happens between two questions that one command asks
  the node. Of all the payments for one deposit only one may ever be able to
  confirm, and only the payout or the refund may spend it.
- [The vault](../light-deploy.test.ts) is deployed once, and its storage bought
  once and for that contract, although the module goes in chunks of which a
  pause may keep some out, and longer chains replace the newest Momentums.
- [What comes back](../vault-withdraw.test.ts) has to be sent by Settlement
  before the program that brings it to Zenon ends, whatever others relay
  meanwhile, whatever a longer chain undoes and however far the gateway lags.
- [A payout](../light-owner.test.ts) may go out only on an authorization that no
  longer chain takes away any more, up to the depth that the signers ask for.
  The depositor's own program ends only once its call lies a minute deep.
- [What a round reads](../light-owner.test.ts) has to be of one batch that
  Settlement or the operator's own executor holds, also where a gateway shows
  something else.

CI plays a few of these with every change. On 31 December 2026 it played 3.6
million worlds of an account's calls, 1.4 million with two deposits side by
side, and 1.2 million each of a deposit and of what comes back
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52964808223)),
120,000 deployments
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52972417263)),
3.6 million of the signers' chains
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52935288244)),
and 1,729 of the wallets' worlds
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52909583696)).
All of them passed. Before that the same kinds of worlds had shown
[four ways](../../../docs/evidence-history.md#permanent-evidence-archive) in
which a call could go out twice. Of what a round reads it played 1.2 million
worlds the day before
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52825206373)).

## Your nodes

The programs below ask nodes of your own: Bitcoin Core, a Zenon node, or both.
They have to be level with their networks first. If the newest Momentum of the
Zenon node is ten minutes old, a program says so. It goes by the clock of its
machine, so let that follow the time of the network, as `timedatectl` shows it.
The network changes its rules with sporks. A node whose version does not know a
new one stands from then on, and the program names that spork.

The relayer and the programs for a deposit work with Bitcoin Core from version
26.2 on. A wallet that [shares a key](#sharing-the-releases-key) takes 32.1 or
newer. An older node does not know such a key or crashes at it, so the wallet's
program looks at the version first. CI runs 26.2, 28.4, 30.6, 32.1 and 32.2.

The examples expect Bitcoin Core as a service of the user `bitcoin`, with its
data in `/var/lib/bitcoind`. Core writes the cookie for its commands there, for
that user alone. With `rpccookieperms=group` in its `bitcoin.conf` the group
`bitcoin` can read it too. Join that group, and log in again:

```sh
sudo usermod --append --groups bitcoin "$USER"
```

Whoever reads the cookie can also pay from the node's wallets. So keep no wallet
on a node that a relayer asks. If Core runs as yourself, its cookie is
`~/.bitcoin/.cookie`, and you need no group.

A node with `rpcpassword` in its `bitcoin.conf` writes no cookie. Then make a
file with the node's `rpcuser`, a colon and its `rpcpassword` in one line, let
only the group `bitcoin` read it, and name it wherever this page has a cookie.

## Before a deployment

1. Choose the rules in [`mainnet.rs`](src/mainnet.rs): how deep a block has to
   be, and for how long, before a deposit, before a refund, and before the
   client's root passes it. The [prices of a
   forgery](../light-vault-design.md#what-a-forgery-costs) follow from them.
   `CSV_DELAY` says how many blocks after the funding its depositor can take the
   bitcoin back alone. The deposit takes about 180 of them with these rules, and
   the payout has to confirm in the rest, after the domain's [withdrawal
   delay](#a-deposit-and-its-refund) if there is one. So it is 1,008 there, a
   week. The module does not build with rules that contradict each other, such
   as a root that settles sooner than a refund. `ROOM` says for how many blocks
   to come the vault keeps room, and `FEE_ZNN` and `FEE_QSR` what a deposit pays
   for its storage. Set them at least at what 260 bytes of quota cost.
2. Pin a block four days below the tip as the client's root, where the rules
   keep it later too. The module trusts it without a proof, so take it from a
   node that you trust. The commands below pick one.
3. [Build the module](#building-the-module) with that root, which also runs its
   tests. Let somebody else build it with the same root, from a node of their
   own, and compare the hashes.
4. Rehearse it. With `network` set to `mainnet` the [devnet
   workflow](../../../.github/workflows/light-devnet.yml) picks a root four days
   below the tip, builds the module with the commands below and deploys it on an
   isolated devnet. A relayer with the configuration below brings the client to
   mainnet's tip, makes the room and keeps the client there for an hour. On 1
   January 2027 it was [level after 35
   minutes](../spv-devnet-runs.md#on-mainnets-own-blocks) and 73 million gas,
   and the vault could take a deposit after 80 minutes and 145 million.
5. [Deploy it](#deploying-the-vault) so that nobody can ever change it. Its
   contract ID is part of every funding, so nothing moves to another deployment
   later. Publish that ID together with the module's hash, the commit of this
   repository and the root's height. Then anybody can [build the module
   again](#building-the-module) and compare, and knows which programs fit it.
6. The same program buys storage quota for it: 650 KB for the room, up to 180 KB
   for the blocks above the root, some 630 KB for each year of kept hashes, and
   260 bytes for each deposit. With less than the first two the client may stand
   still until somebody buys more. A reserve helps after two weeks in which
   Settlement took no calls, since the blocks that come at once then take 420 KB
   of the room. With as much in reserve the vault takes deposits again after
   four hours. Without it the client's root has to make the room first, which
   takes 38 hours.
7. Start [a relayer](#running-a-relayer) before the first deposit, and better
   two by different people. The first call puts the client into the contract.
   Once the client is level with the network, the relayer makes the room, in
   some 160 calls.

### Building the module

[`check.sh`](check.sh) needs Go 1.27.5, Rust 1.99.1, a C compiler and `jq`. With
this repository in `/opt/zenon-btc-vault`, where [the
programs](#installing-the-programs) expect it too, `tests.header_node` picks a
root some 590 blocks below the tip of your own node, saves the headers around it
and prints the height of the `first` one. It takes none from a node that is
still catching up, since the root would lie too deep then. `check.sh` pins the
block 1,844 above that one in [`mainnet.rs`](src/mainnet.rs), builds the module,
and lets it follow all the other headers up to the tip:

```sh
rustup toolchain install 1.99.1 --profile minimal --target wasm32v1-none --component rust-src,clippy,rustfmt
cd /opt/zenon-btc-vault
python3 -B -m tests.header_node root 8332 /var/lib/bitcoind/.cookie "$HOME/headers.bin" | tee "$HOME/root.json"
bash research/zeno-multi-asset-vault/contract-light-client/check.sh "$HOME/vault-build" "$HOME/headers.bin" \
  "$(jq -r .first "$HOME/root.json")"
cat "$HOME/vault-build/sdk/examples/btc_vault_light/artifacts/btc_vault_light_mainnet.hashes.json"
```

`code_hash` in the last file is the module's hash, and `root` in `root.json` the
root's height. Before others trust a vault they build its module again, from the
same commit and with a node of their own. They put the root's height, here
981360, at the end of the third command, and run the others as they are:

```sh
python3 -B -m tests.header_node root 8332 /var/lib/bitcoind/.cookie "$HOME/headers.bin" 981360 | tee "$HOME/root.json"
```

They get the same hash only if the root is a block of the chain that their node
follows, and if nobody has changed the contract. The machine makes no
difference. Another version of Rust would, so `check.sh` stops where it finds
one. By itself Cargo gives each kind another order of the module's functions, so
`check.sh` calls rustc through a [wrapper](harness/rustc-any-host.sh). CI builds
the module on three kinds of machines, Linux and macOS among them, and compares
the hashes.

## Installing the programs

The relayer and the programs for a deposit are TypeScript, and import two
packages at the commits that Zeno's devnet pins.
[`check-relayer.sh`](../check-relayer.sh) fetches that devnet, puts the programs
into its `flows` directory, installs the packages from GitHub and npm, and runs
the type check and the programs' tests. It starts no devnet. A machine that
gives it a quarter of a processor needs some ten minutes for that. npm builds
the two packages from their sources and takes 2.5 GB of memory meanwhile, and 1
GB with swap for the rest will do. Where less is free the script stops before
that, since Linux could end one of your nodes to make room. What the programs
decide is Python in a checkout of this repository, which each configuration
names as its `repository` and which needs nothing but Python 3.9 or newer.
Zeno's packages ask for Node.js 22.23, 24.17 or 26.1, or a later one of the same
kind. CI installs the programs with each of these three on Ubuntu 24.04, whose
Python is 3.12, and with the second one also on Ubuntu 26.04, whose Python is
3.14. On 31 December 2026 the commands on this page also worked on Debian 13
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52999747029))
and on Fedora 45 with SELinux
([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52998068848)).
The services look for Node.js at `/usr/bin/node`:

```sh
sudo git clone https://github.com/edgepillar/zenon-btc-vault.git /opt/zenon-btc-vault
sudo chmod -R a+rX /opt/zenon-btc-vault
bash /opt/zenon-btc-vault/research/zeno-multi-asset-vault/check-relayer.sh "$HOME/vault-programs"
sudo cp -R "$HOME/vault-programs/devnet" /opt/spv-relayer
sudo chmod -R a+rX /opt/spv-relayer
```

`chmod` lets the relayer's user read both, also where the administrator has set
that nobody reads what somebody else makes.

The programs read the state of the module that their own commit builds, and
another commit may keep it in another form. So whoever joins a vault that is
deployed already takes the commit of that deployment, right after the clone:
`sudo git -C /opt/zenon-btc-vault checkout "$commit"`. Another one fits only if
it builds a module with the same hash. To change to it, stop the relayer and
remove the programs of the old one:

```sh
sudo systemctl stop spv-relayer@light.service
sudo rm -r /opt/zenon-btc-vault /opt/spv-relayer "$HOME/vault-programs"
```

Then install both directories again, and the module's files as below. The
relayer's key, configuration and budget lie elsewhere. The commands that [check
it](#as-a-service) also put the new commit's units in place, and then it can
start again.

The configurations name the module's interface and its rules: the depths, the
delays, the room and the fees that [`mainnet.rs`](src/mainnet.rs) gives it. The
configuration for a deployment names the module too. All of them come from [the
build](#building-the-module):

```sh
cd "$HOME/vault-build/sdk/examples/btc_vault_light/artifacts"
sudo install -m 0644 btc_vault_light_mainnet.wasm btc_vault_light_mainnet.interface.json \
  btc_vault_light_mainnet.rules.json /opt/spv-relayer/
```

The files of a second vault have the same names, although its module has another
root. So on the same machine they take a directory of their own, such as
`/opt/spv-relayer/second`, which its configurations name. If that vault needs
another commit, the checkout and the programs do too.

A program that calls the vault has an account of its own.
[`vault-key.ts`](../vault-key.ts) makes a key file for it, encrypted with a
password, and prints the address, which the configuration also names. For a
deposit:

```sh
cd /opt/spv-relayer
(umask 077 && openssl rand -hex 24 > "$HOME/owner.password")
node --import tsx flows/vault-key.ts "$HOME/owner.key.json" < "$HOME/owner.password"
```

Keep a copy of both files elsewhere, since the deposit comes back to this
account. What somebody sends to an account counts only once the account has
received it. [`vault-receive.ts`](../vault-receive.ts) takes the ZNN and QSR
that wait for it, and leaves payments below a hundredth of a coin alone. A
payment waits there once a Momentum holds it, some ten seconds or more after it
was sent. If the program took nothing, run it again. It works with the
configuration of each program that has a key. Run it while no other program of
the same account sends something.

The programs start from `/opt/spv-relayer`, each with a configuration of its
own, in which every path is absolute. The next sections show them all:

```sh
cd /opt/spv-relayer
node --import tsx flows/vault-receive.ts "$HOME/deploy.json"
node --import tsx flows/light-deploy.ts --costs "$HOME/deploy.json"
node --import tsx flows/light-relayer-service.ts --check "$HOME/relayer.json"
node --import tsx flows/light-deposit.ts "$HOME/deposit.json"
node --import tsx flows/light-refund.ts "$HOME/refund.json"
node --import tsx flows/vault-withdraw.ts "$HOME/refund.json"
node --import tsx flows/light-release.ts "$HOME/release.json"
node --import tsx flows/light-status.ts "$HOME/status.json"
```

`--costs` says what a deployment costs and sends nothing. `--check` reads the
relayer's configuration and key and ends. Without it the relayer runs until it
is stopped. The wallets need [Bitcoin Core](#sharing-the-releases-key) 32.1 or
newer.

## Deploying the vault

[`light-deploy.ts`](../light-deploy.ts) deploys the module and buys storage
quota for it. `codeHash` is the module's hash, which several people should have
got from builds of their own. `storage` is the quota that the contract has to
have, in bytes. This one is for the first weeks, with a reserve. Whoever runs
the domain names its `gateway`, its `domainId` and its `network`, the name that
its chain ID is made from. The program ends if the gateway has another one:

```json
{
  "zenon": { "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "chainId": 1, "domainId": 1 },
  "vault": {
    "module": "/opt/spv-relayer/btc_vault_light_mainnet.wasm",
    "interface": "/opt/spv-relayer/btc_vault_light_mainnet.interface.json",
    "codeHash": "0101010101010101010101010101010101010101010101010101010101010101"
  },
  "network": "example",
  "key": {
    "file": "/home/owner/owner.key.json", "passwordFile": "/home/owner/owner.password", "index": 0,
    "address": "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  },
  "plasmaLimit": "2000000", "storage": 1310720
}
```

The account pays for each byte of the module and of the quota. At the devnet's
prices of 0.00001 ZNN a byte that is 0.55 and 13.1 ZNN. The module goes out in
four chunks, each of which needs the plasma of some 530 fused QSR at the lowest
price. An account with less does proof of work for some 20 minutes for each of
them, and starts again when others have raised the price meanwhile.

The program prints the contract's ID. That follows from the place of the
deployment among the domain's inputs, which a longer chain of Zenon's can
change, so it comes only once the deployment lies a minute deep. Put it into
`vault` as `contract` then. With it the program deploys nothing and buys only
what the quota lacks of `storage`. So anybody can top a vault up with it, from
an account of their own.

It waits for the batches with its calls for as long as they take. It can be
stopped meanwhile, and ends by itself if a longer chain has taken one of its
calls away. Started again it looks for a deployment of the same module that its
account has made, and for its last purchase, and makes neither twice. A second
contract of the same module takes another account.

## Running a relayer

[`light-relayer-service.ts`](../light-relayer-service.ts) is a program that
keeps the client up to date, with an account of its own and one or more Bitcoin
nodes. It follows the node with the most work whose chain holds the client's
root, and raises an alert when another one fails, lags, or follows another
branch. It reads headers alone, so they may be pruned. For the module with
mainnet's rules a configuration looks like this:

```json
{
  "zenon": { "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "chainId": 1, "domainId": 1 },
  "vault": {
    "contract": "abababababababababababababababababababababababababababababababab",
    "interface": "/opt/spv-relayer/btc_vault_light_mainnet.interface.json",
    "rules": "/opt/spv-relayer/btc_vault_light_mainnet.rules.json"
  },
  "key": {
    "file": "/etc/spv-relayer/light/key.json", "passwordCredential": "relayer-password", "index": 0,
    "address": "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  },
  "repository": "/opt/zenon-btc-vault",
  "bitcoin": [
    { "rpcPort": 8332, "cookie": "/var/lib/bitcoind/.cookie" },
    { "rpcPort": 18332, "cookie": "/var/lib/bitcoind-second/.cookie" }
  ],
  "intervalMs": 60000, "lagAlert": 3, "ageAlert": 180, "margin": 30, "plasmaLimit": "2000000",
  "storageAlert": 262144,
  "budget": { "gasPerDay": 1000000000, "state": "/var/lib/spv-relayer/light/budget.json" },
  "alert": [
    "/usr/bin/python3", "-I", "-B", "/opt/zenon-btc-vault/vault_evidence/spv_alert.py", "/etc/spv-relayer/light/webhook.json"
  ]
}
```

`margin` says how many Momentums before the clock would stand it sends an input.
Each block goes once. It goes again only if its call has failed, if the Zenon
node was out of reach for more than a minute right after it, or if the vault's
state holds the call and does not show the block. So a domain whose executor was
down for a week finds each block once, and has soon caught up. After a piece
that needs more gas than an input has, it sends half as many blocks, and only
after eight that fit twice as many again. A tick goes right before a single
block that did not fit, since the root's steps come first in an input, and more
ticks if that is not enough.

The budget bounds what a day may cost, but never holds back an answer to a
branch that the node does not follow. The answer goes on until the vault shows
the node's chain again. A usual day takes some 60 million gas, and the day after
two weeks without Settlement up to 820 million. With less than that the client
is level with the network only a day or more later. The last tenth of the budget
is for the client's clock, which needs some 40 million a day, so other blocks
wait then. More room waits once half of the budget is used. A relayer that comes
after five weeks without one is level with the network after 28 hours with this
budget, and two days later the vault takes deposits again.

Below `storageAlert` bytes of storage quota left the relayer raises the
`storage` alert. The client needs about 1.7 KB more a day, and 420 KB at once
after two weeks without Settlement. They come out of the
[room](#room-for-the-blocks-to-come), which the relayer fills again from the
quota that is left. With none left it lets a root that lags behind pass more
blocks, which makes room as well. If that is not enough, the client still
follows the network, but the room gets smaller, and below `room` blocks the
vault takes no deposit. Anyone can buy the vault more. Where there is storage
for no more blocks at all, the relayer keeps them back until the root has made
some.

Each of its calls fits one send, so it costs no ZNN. The longest has about 400
bytes, for which the account needs some 45 fused QSR at the lowest price of
plasma. QSR is not spent, and others can push that price up, so fuse many times
as much. An account with less does proof of work for each call, which takes some
two minutes for such a one. Count only what you have fused yourself, since
others can fuse QSR for the account and take it back.

The relayer takes less than 300 MB of memory. On the devnet that did not grow in
1,500 rounds. An executor of its own and a sign of life are set up [as for the
other vault's relayer](../spv-operating.md#the-relayer). With such an executor
the relayer still sees the client while the domain's executor or its gateway is
down, and while its own one is down, it goes by what Settlement holds. Without
systemd `passwordFile` names a file with the key's password. Two relayers do not
get in each other's way. A `relay` of blocks that the client has already is a
`tick`.

Nobody can close a vault, and each deposit in it needs a relayer until it is
back. So tell the depositors before you stop yours for good, and let it run
until the last of them has theirs or somebody else relays.

### As a service

systemd 254 or newer starts the relayer with the machine and again after a
crash. The paths in the configuration above are those of an instance `light` of
the template [`spv-relayer@.service`](../spv-relayer@.service). It runs as a
user of its own, which can write below `/var/lib/spv-relayer/light` only. First
come this user, its key, and the token for your alerts' webhook. The key's
password and the token lie on the disk only encrypted, but on a machine without
a TPM their key lies there too. With a TPM, a systemd before 258 would also bind
them to the state of Secure Boot. After an update of that neither the relayer
nor its alert could start, so `--tpm2-pcrs=` leaves it out. `bitcoin` stands for
the group that can read [each node's cookie](#your-nodes), and systemd asks for
the token:

```sh
sudo useradd --system --groups bitcoin --shell /usr/sbin/nologin spv-relayer
sudo install -d -m 0755 /etc/spv-relayer
sudo install -d -o spv-relayer -m 0700 /etc/spv-relayer/light
cd /opt/spv-relayer
password="$(openssl rand -hex 24)"
node --import tsx flows/vault-key.ts "$HOME/relayer.key.json" <<< "$password"
sudo install -o spv-relayer -m 0400 "$HOME/relayer.key.json" /etc/spv-relayer/light/key.json
sudo systemd-creds encrypt --tpm2-pcrs= --name=relayer-password - /etc/spv-relayer/light/password.cred <<< "$password"
systemd-ask-password -n "The webhook's token:" |
  sudo systemd-creds encrypt --tpm2-pcrs= --name=alert-token - /etc/spv-relayer/alert-token.cred
```

Fuse QSR from another account for the address that this prints, and put the
address into `relayer.json`, the configuration above. The key's password is
nowhere else, so on another machine the relayer gets a new key. Its old account
holds nothing, and you can cancel the QSR that you fused for it. The `alert`
command in `relayer.json` posts each alert to the webhook that `webhook.json`
names:

```json
{ "url": "https://alerts.example/hooks/relayer", "source": "light", "tokenCredential": "alert-token" }
```

With both files in the home directory the rest is this. The drop-in
[`light-relayer.conf`](../light-relayer.conf) makes the instance a relayer of
this vault, and the last command checks its configuration and its key:

```sh
sudo install -o spv-relayer -m 0400 "$HOME/relayer.json" "$HOME/webhook.json" /etc/spv-relayer/light/
cd /opt/zenon-btc-vault/research/zeno-multi-asset-vault
sudo install -m 0644 spv-relayer@.service spv-relayer-failure@.service /etc/systemd/system/
sudo install -D -m 0644 light-relayer.conf /etc/systemd/system/spv-relayer@light.service.d/light-relayer.conf
sudo systemctl daemon-reload
sudo systemd-run --pipe --wait --collect -p User=spv-relayer -p WorkingDirectory=/opt/spv-relayer \
  -p LoadCredentialEncrypted=relayer-password:/etc/spv-relayer/light/password.cred \
  /usr/bin/node --import tsx flows/light-relayer-service.ts --check /etc/spv-relayer/light/relayer.json
```

Once that says `LIGHT_RELAYER_CHECKED`, try the alerts. The unit that tells you
when systemd gives up on the relayer posts `unit-failed` when you start it
yourself too. The command fails if the webhook does not take it, and `journalctl
-u spv-relayer-failure@light` says why:

```sh
sudo systemctl start spv-relayer-failure@light.service
```

See that it has arrived where you read your alerts, and start the relayer.
`journalctl -u spv-relayer@light` has its log:

```sh
sudo systemctl enable --now spv-relayer@light.service
```

To change its configuration later, install `relayer.json` again as above. Then
`sudo systemctl restart spv-relayer@light.service` makes the relayer read it.

A second vault's relayer on the same machine is another instance. Its name takes
the place of `light` in these commands and in the paths of its configuration,
and the user is there already. It has a key, a budget and a `source` for its
alerts of its own. If its programs lie in another directory, a second drop-in in
`/etc/systemd/system/spv-relayer@NAME.service.d` sets `WorkingDirectory=`.

### What its alerts ask for

An alert is posted once when it begins and once when it ends. A relayer that
starts again posts what still holds once more, and the end of what has passed
meanwhile. Nothing posts the end of `unit-failed`.

| Alert | What it says | What to do |
| --- | --- | --- |
| `behind` | The node is below the client's root, or the client follows a branch that the node's chain does not outweigh | See whether your nodes are up to date. If they are, somebody shows the client a private branch. The relayer answers as soon as the public chain has more work, so keep it running |
| `disconnected` | No node's chain holds the client's root, or the next input moves the root to another chain | Compare the block that the alert names, by its height and hash, with other nodes: `bitcoin-cli getblockhash HEIGHT` shows theirs, and so does any explorer. If yours are wrong, repair them. If the client is, it follows another branch for good, and nobody should deposit any more |
| `node-1-failed`, `node-1-below`, `node-1-disconnected`, `node-1-branch`, `node-1-lagging` | One of several nodes is down, short, on another chain, or behind | Repair it. The relayer goes on with the others |
| `node-1-old` | The node has seen no block for `ageAlert` minutes. By chance that happens once in years | See whether the node has peers, and whether the clock of the relayer's machine is right. A node without peers answers from an old chain, so the client may miss the public one's blocks |
| `node-1-warns` | Bitcoin Core warns of something itself, and the alert has its words: new rules of the network that this version does not know, a longer chain that it refuses, or a disk or a clock that fails | For new rules, install a newer version. If it refuses a longer chain, compare with other nodes. Either its data is damaged, or miners extend a block that is not valid. The client sees headers alone, so anybody can show it that chain, and nobody should deposit before it is over |
| `budget` | Nine tenths of the day's gas are used, and the rest is for the client's clock. It ends once less than half is used | See what used it: the log has a line `LIGHT_RELAYER_CALL` with the gas of each call. After a long pause that is normal, and a larger `gasPerDay` lets the client catch up sooner |
| `storage` | The vault has less storage quota left than `storageAlert` | Buy quota for the vault with a larger `storage` in [`light-deploy.ts`](#deploying-the-vault). Anyone can. Without it the vault takes no more deposits in time |
| `plasma` | The QSR fused for the relayer's account gives less than twice the plasma that its longest call takes at the present price | Fuse more QSR for the account that the alert names. If the price has risen, somebody may be keeping the relayer out. Where the QSR does for a call at the lowest price only, the relayer waits until the price falls, and an answer to a branch waits as well |
| `paused` | Settlement takes no calls | Nothing helps but waiting. Make sure that the relayer runs when the pause ends |
| `change` | Settlement's administrator has announced another runtime for the domain | See what changes, and whether this repository has a version of the programs for it. The administrator's call to Settlement that announced it has the new values, and an explorer shows it. The relayer goes on meanwhile. The alert ends once the change is in force or has lapsed |
| `unsettled` | No batch has held a call for long | The domain's executor is down or late. The relayer goes on to hand each new block to Settlement, where all of them wait for the executor |
| `executor` | An executor of your own is down, behind, or stands still | Read its log. The relayer goes on with the domain's gateway |
| `gateway` | Beside an executor of your own: the domain's gateway shows no state | The relayer goes on with your own executor. Tell the domain's operator |
| `refused` | The contract has turned down a call | Read the reason. The relayer reads the client again and goes on |
| `failed` | A round failed, with the reason | The relayer tries again after its interval. If it stays, read the reason. If the contract has another module than the rules, take the rules of its own build. If the gateway does not answer, the relayer sees nothing and sends nothing until it does, or until you name another one or an executor of your own. The same holds for a gateway that lags behind Settlement or disagrees with it. If the Zenon node has seen no Momentum for minutes, see whether it has peers and whether the clock is right. If the reason names a spork, install a newer version of that node. If the node does not answer, start it. The relayer waits for it, also after a restart of the machine. With `ENOSPC` the disk is full. The relayer goes on, but after a restart it counts the day's gas from the last budget that the disk took |
| `unit-failed` | systemd has given up on the service | Exit status 78 means its configuration, key or budget file. The relayer does nothing until somebody starts it again |

## A deposit and its refund

Two programs take the owner's steps, and
[`light_owner.py`](../../../vault_evidence/light_owner.py) decides each from the
vault's proven state and the owner's Bitcoin node. They keep no state, so they
can be stopped at any time and started again. Before each call they make sure
that the state holds the account's last one, and that Settlement has received
that for a minute, since a longer chain can still replace the newest Momentums.
So a program that has lost sight of its call, or was started again right after
it, does not hand a deposit over twice. For the same reason they end only once
the call that wrote the vault's record lies a minute deep. An account can have
several deposits at once, each with a configuration of its own, and their
programs can run side by side.

With mainnet's rules the owner has to plan for these times, at ten minutes a
block. A pause of Settlement adds its own length to each wait of the vault.

| Step | When |
| --- | --- |
| The vault takes the deposit | 30 hours after the payment's block: 144 blocks and six hours |
| The payout has to be confirmed | Within the 5.7 days after that |
| The owner can take the bitcoin back alone, if no payout came | A week after the payment's block |
| The vault pays the deposit back | 30 hours after the block of that refund |

A domain can have a withdrawal delay besides, before anything that the vault has
decided counts at Settlement. Zeno's documents give the test networks a day, and
mainnet none. The signers let a payout out only after that delay, so it takes as
much from the 5.7 days, and with one of five days no payout would be in time. A
deposit that the vault has paid back reaches the owner's account that much
later.

[`light-deposit.ts`](../light-deposit.ts) first says what the owner's Bitcoin
wallet has to pay, once the client follows the node's chain, somebody keeps it
running, the vault has storage for a deposit, Settlement takes one, and the
owner's account holds it with the fee. With the payment's `txid` in the
configuration it waits until the client has settled the payment's block, and
then registers the deposit. `rules` is the file that the build writes beside the
module, with the module's hash. The program ends if that is not `codeHash`.
`asset` is `ZNN` or `QSR`, `amount` the deposit in its smallest unit, which comes
back in full, and `sats` the bitcoin. The program attaches the module's fee to
the deposit.

The bitcoin can be paid out to a Taproot address only, one that starts with
`bc1p`. `recipient` is that address as the `witness_program` that
`bitcoin-cli validateaddress` prints for it, and not a public key from a wallet.
The other two keys come from [the wallets](#sharing-the-releases-key):

```json
{
  "zenon": { "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "chainId": 1, "domainId": 1 },
  "vault": {
    "contract": "abababababababababababababababababababababababababababababababab",
    "codeHash": "0101010101010101010101010101010101010101010101010101010101010101",
    "interface": "/opt/spv-relayer/btc_vault_light_mainnet.interface.json",
    "rules": "/opt/spv-relayer/btc_vault_light_mainnet.rules.json"
  },
  "network": "example",
  "key": {
    "file": "/home/owner/owner.key.json", "passwordFile": "/home/owner/owner.password", "index": 0,
    "address": "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  },
  "repository": "/opt/zenon-btc-vault",
  "bitcoin": { "rpcPort": 8332, "cookie": "/var/lib/bitcoind/.cookie" },
  "deposit": {
    "asset": "ZNN", "amount": 700000000, "sats": 1250000,
    "recipient": "4242424242424242424242424242424242424242424242424242424242424242",
    "refundKey": "1111111111111111111111111111111111111111111111111111111111111111",
    "cooperativeKey": "2222222222222222222222222222222222222222222222222222222222222222"
  },
  "from": 979000, "intervalMs": 60000, "plasmaLimit": "2000000"
}
```

Once the owner has taken the bitcoin back,
[`light-refund.ts`](../light-refund.ts) waits until the client has settled the
refund's block, sends a long coinbase ahead in pieces, and gets the deposit
back. Once the vault has paid, the domain's executor sends the deposit on to the
owner's account after the domain's withdrawal delay, and the owner receives it
there with `vault-receive.ts` or any wallet. A deposit that the vault refuses
comes back in the same way. `txid` is the payment, and `refunds` every refund of
it that the owner has signed:

```json
{
  "zenon": { "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "chainId": 1, "domainId": 1 },
  "vault": {
    "contract": "abababababababababababababababababababababababababababababababab",
    "interface": "/opt/spv-relayer/btc_vault_light_mainnet.interface.json",
    "rules": "/opt/spv-relayer/btc_vault_light_mainnet.rules.json"
  },
  "key": {
    "file": "/home/owner/owner.key.json", "passwordFile": "/home/owner/owner.password", "index": 0,
    "address": "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  },
  "repository": "/opt/zenon-btc-vault",
  "bitcoin": { "rpcPort": 8332, "cookie": "/var/lib/bitcoind/.cookie" },
  "deposit": {
    "txid": "3333333333333333333333333333333333333333333333333333333333333333",
    "refunds": ["4444444444444444444444444444444444444444444444444444444444444444"]
  },
  "from": 979000, "intervalMs": 60000, "plasmaLimit": "2000000"
}
```

Both programs wait for more than a day, and in a terminal they end with it. So
let systemd run them. It starts them again if a node was not up yet, and once
they are done they end by themselves:

```sh
sudo systemd-run --collect --unit=vault-deposit -p User="$USER" -p WorkingDirectory=/opt/spv-relayer \
  -p Restart=on-failure -p RestartSec=60 -p RestartPreventExitStatus=78 \
  /usr/bin/node --import tsx flows/light-deposit.ts "$HOME/deposit.json"
```

For a refund it is `light-refund.ts` with `refund.json`, as the unit
`vault-refund`. Another deposit at the same time takes a unit of another name.
`journalctl -u vault-deposit` has what the program says. Look at it every day,
and give the command again after a restart of the machine. If nobody does, the
vault never takes the deposit, and the bitcoin comes back only after a week.
Before you change the configuration, stop the program with
`sudo systemctl stop vault-deposit`.

Nobody but the owner can get a deposit back, so a lost machine must not take it
along. Keep a copy of these elsewhere, best before you pay:

- the account's key file and its password;
- the wallet's backup and the `join` command from [step
  2](#sharing-the-releases-key);
- `deposit.json`, in which the contract and the keys stand, and later the `txid`
  of the payment and of each refund;
- `/opt/zenon-btc-vault` and `/opt/spv-relayer`. To install them again, all of
  their sources on GitHub and npm would have to be there still.

The programs keep nothing else. So another machine of the same kind, with these
and nodes of its own, goes on where this one stopped. Should this one run again
beside it, only one of the two hands the deposit over.

The vault pays a deposit back only while somebody keeps its client running. If
nobody does, the refund's program says that no input has reached the client, and
waits. The owner depends on nobody for that. Until the deposit is back, a
[relayer](#running-a-relayer) of the owner's own can do it, with another account
and the same Bitcoin node. One that is started by hand runs as the owner, so the
node may keep the owner's wallet. It has a `passwordFile` in place of
`passwordCredential` and its `state` in the home directory. It needs no webhook,
but `"alert": ["/usr/bin/true"]`, since its output has the alerts too.

Nor does the way from the vault to the owner's account depend on an executor.
Settlement lets anybody relay a payment and release it, and pays its recipient
all the same. If a deposit that the vault has paid back or refused has not come
an hour after the withdrawal delay, [`vault-withdraw.ts`](../vault-withdraw.ts)
brings it, with the configuration of the refund or of the deposit. It ends once
nothing has been on its way to the account for a minute, and then
`vault-receive.ts` takes the payment. It only needs a gateway that shows the
domain's messages, and any gateway will do, since the program checks each
message against the batch that Settlement holds.

The owner's calls carry a proof of 2 to 5 KB, for which the account needs the
plasma of some 95 to 195 fused QSR at the lowest price, and 300 for a piece of a
long coinbase. With less it does proof of work for each call, and shows nothing
else until that is done. On GitHub's runners, at some 1.2 million tries a
second, that takes four to eight minutes. It is a matter of chance, and one in
twenty takes three times as long.

An owner who runs an executor can name it in `zenon` as `executor`, [as for a
relayer](../spv-operating.md#the-relayer). The programs then see a call sooner,
and go on while either that one or the domain's gateway is down.

`from` is the height from which the node looks for the owner's transactions. The
node may be pruned and needs no transaction index, but it has to keep the block
of the payment or the refund until the vault has taken its proof. If it no
longer has that block, the program says so, and Core's `getblockfrompeer`
fetches it again from a peer that keeps all blocks. A node finds a transaction
at once while nobody has spent its first output. After that, as when the wallet
has paid with what came back, it reads every block from its tip down. A program
gives it an hour for that, which is enough for the blocks of a year on most
machines and of months on a small one. A node with `txindex=1` in its
`bitcoin.conf`, which none that is pruned can have, never has to search.

The vault takes the deposit only if its output is the first one of the payment.
A wallet that raises the fee of the payment makes another transaction, and
Core's `bumpfee` can put the change first in it. Core's `send` keeps the order
if it gets the first payment's `inputs` along with the same `outputs` and
`options`, and so does [`pay`](#sharing-the-releases-key) below. The new `txid`
then takes the place of the old one. In the same way `refunds` gets each refund
that went out. No bitcoin and no deposit goes out once the client has had no
input for `quiet` Momentums, 720 by default. And no deposit follows a payment
that something has spent, or that the owner can take back by now, since nobody
would let a payout out any more. Both programs have [run on the
devnet](../spv-devnet-runs.md#the-vault-on-a-light-client).

Settlement's administrator can give the domain another runtime, and has to
announce that two days ahead at least. While such a change waits, neither the
bitcoin nor the deposit goes out, and the program says when it can come and
under which hash. Look at what changes. If you take it, add `"knownChange"` with
that hash to the configuration, beside `network`. Otherwise the program goes on
once the change is in force or has lapsed.

## A payout

The bitcoin can go to the agreed recipient while the depositor cannot take it
back yet. The depositor allows that with the vault's one authorization. With
`"authorize": true` in the `deposit` of its configuration its program takes that
too, right after the deposit or when it is started again later.

Once the payout has confirmed, the deposit stays in the vault, and neither the
depositor nor anybody else gets it. So whoever authorizes a payout gives up the
deposit along with the bitcoin. If no payout comes, the authorization costs
nothing: the depositor takes the bitcoin back as before, and then the deposit.

Whoever signs with the key of the cooperative release cannot take a payout back,
so each signer has to look first. [`light-release.ts`](../light-release.ts) does
that and signs nothing itself. It waits until Settlement has finalized a batch
with the authorization. Where a domain has no withdrawal delay, that is at once,
and a longer chain can still replace Zenon's newest Momentums. The bitcoin would
be gone then, and the deposit perhaps not in the vault. So the program also
waits until the authorization lies `deep` Momentums deep, by default an hour.
The signer's own Bitcoin node has to show the payment, as deep as the module
asks and unspent. Then the program prints the output, the recipient and the
first block that could hold a refund instead. It has no key and needs none.
`owner` is the depositor's Zenon account, and the rest of `deposit` is what the
parties have agreed on:

```json
{
  "zenon": { "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "chainId": 1, "domainId": 1 },
  "vault": {
    "contract": "abababababababababababababababababababababababababababababababab",
    "codeHash": "0101010101010101010101010101010101010101010101010101010101010101",
    "interface": "/opt/spv-relayer/btc_vault_light_mainnet.interface.json",
    "rules": "/opt/spv-relayer/btc_vault_light_mainnet.rules.json"
  },
  "network": "example",
  "repository": "/opt/zenon-btc-vault",
  "bitcoin": { "rpcPort": 8332, "cookie": "/var/lib/bitcoind/.cookie" },
  "deposit": {
    "owner": "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", "asset": "ZNN", "amount": 700000000,
    "sats": 1250000,
    "recipient": "4242424242424242424242424242424242424242424242424242424242424242",
    "refundKey": "1111111111111111111111111111111111111111111111111111111111111111",
    "cooperativeKey": "2222222222222222222222222222222222222222222222222222222222222222",
    "txid": "3333333333333333333333333333333333333333333333333333333333333333"
  },
  "blocks": 144, "deep": 360, "age": 180, "from": 979000, "intervalMs": 60000
}
```

`blocks` says how many of the coming blocks the payout has to have for itself,
here a day of them. With fewer left the program ends with status 1, and the
depositor takes the bitcoin back. A node that has lost its network would count
too many blocks left. So no payout goes out once the node has seen no block for
`age` minutes. A late clock would hide that, so none goes out either while the
newest block is more than two hours ahead of it. The answer holds for the
moment, so sign and send at once, or ask again. A payout that waits for its
block after the CSV delay can still lose to a refund, so raise its fee in time.
[`light_release.py`](../../../vault_evidence/light_release.py) decides.

## Sharing the release's key

Whoever holds the release's key alone can take the bitcoin at any time, so
nobody should. [`light_wallet.py`](../../../vault_evidence/light_wallet.py)
shares it with MuSig2 between several signers, each with a wallet of Bitcoin
Core on a node of their own. Nothing goes out unless all of them sign. The
depositor should be one of them. Then the others cannot take the bitcoin, not
even all together. If one of them is gone or refuses, the depositor's wallet
takes it back alone after the CSV delay. So the recipient can count on a payout
only once it has confirmed, even after the authorization.

```sh
bitcoin-cli -rpccookiefile=/var/lib/bitcoind/.cookie -named createwallet wallet_name=vault load_on_startup=true
wallet() {
  PYTHONPATH=/opt/zenon-btc-vault python3 -B -m vault_evidence.light_wallet --rpc-port 8332 \
    --cookie /var/lib/bitcoind/.cookie --wallet vault "$@"
}
```

With `load_on_startup` the node opens the wallet again after a restart. A wallet
with a passphrase has to be unlocked for every step but `share`. It may be locked
between the two rounds of a signature.

1. Every signer shows two public keys for the deposit with `wallet share 0`.
   The number is another one for each deposit. The signers send each other the
   `release` keys, and the depositor sends the others its `refund` key and the
   address of its Zenon account too.
2. Each of them makes the output from these keys:

   ```sh
   wallet join 0 --csv-delay 1008 --refund "$refund" "$release1" "$release2"
   ```

   The delay is `csvDelay` in the module's rules. All of them have to see the
   same `address`, `cooperativeKey` and `refundKey` before anybody pays. The two
   keys go into the configurations above. The wallet needs a new backup now. Keep
   this command too: with an older backup, call it again before anything else.
3. The depositor runs `light-deposit.ts`, keeps the payment that it prints in a
   file, and pays it:

   ```sh
   cd /opt/spv-relayer
   node --import tsx flows/light-deposit.ts "$HOME/deposit.json" | tee "$HOME/deposit.log"
   sed -n 's/^LIGHT_DEPOSIT_PAYMENT //p' "$HOME/deposit.log" > "$HOME/payment.json"
   wallet pay "$HOME/payment.json" --feerate 5
   ```

   The `txid` that the last command prints goes into `deposit.json`, and with it
   the program [runs on](#a-deposit-and-its-refund) until the vault has the
   deposit. The other signers need it for their `release.json`.

   The command takes only coins that a block has, so a second deposit from the
   same coins waits for the block with the first one's payment. With a higher
   rate it replaces the payment while no block has it, and the new `txid` takes
   the place of the old one everywhere. If the wallet has paid for something
   else with the change meanwhile, that would be gone, and the command says so
   and does nothing. If the payment loses its coins to another transaction, it
   pays again only after that one has six blocks, since both payments could
   count otherwise. Another wallet can pay as well, since Core's `send` takes
   the `outputs` and `options` as they are. Then first compare the address in it
   with the one from step 2, as `pay` does by itself. With a typing error in a
   key of the configuration it is another one, and none of the wallets could
   take the bitcoin back from there. A wallet that has joined counts the
   deposits' outputs among its own coins, although it cannot sign for them
   alone. `pay` and `send` lock them in the wallet, so that it pays for nothing
   with them. Until then a payment from the same wallet can fail, so give the
   vault a wallet of its own.
4. Every signer runs `light-release.ts` against a node of their own and keeps
   the payout that it prints. Its `address` has to be the recipient's. Then the
   first one signs, and the PSBT goes round until it is `complete`, which takes
   each of them twice:

   ```sh
   cd /opt/spv-relayer
   node --import tsx flows/light-release.ts "$HOME/release.json" | tee "$HOME/release.log"
   sed -n 's/^LIGHT_RELEASE_PAYOUT //p' "$HOME/release.log" > "$HOME/payout.json"
   wallet sign "$HOME/payout.json" --blocks 144
   wallet sign "$HOME/payout.json" --blocks 144 --psbt "$psbt"
   ```

   `sign` takes no other transaction than that payout, none that comes too late,
   and none while the signer's node has seen no block for three hours, or for
   the minutes that `--age` allows. The nonces of the first round lie in the
   node's memory. If a node restarts before the second one, start again without
   a PSBT.
5. Anybody with a confirmed coin sends the payout with
   `wallet send "$HOME/payout.json" "$psbt" --feerate 5`. The recipient gets the
   whole deposit, and a second transaction pays for both. To raise the fee, send
   it again with a higher rate. Nobody has to sign again.
6. If no payout came, the depositor takes the bitcoin back with
   `wallet back "$txid" --csv-delay 1008 --feerate 5`. Before that delay is over
   it sends nothing and prints with `from` the first block that can have the
   refund. The txid that it prints later goes into the `refunds` of
   `light-refund.ts`. To raise the fee before a block has it, run it again with
   a higher rate. That makes another refund with a txid of its own, and
   `refunds` needs both. This also works if the vault has not taken the deposit,
   wherever its output lies in the payment.

`join` reads the wallet's private master key from the node and hands it back in
the output's descriptor, since Core takes none without. No other step touches
it, and it never leaves the machine. A
[test](../../../tests/regtest_light_wallet.py) goes through these steps with
Bitcoin Core 32 on regtest: with a node that restarts between the rounds, with a
node for each of the two signers, and with a third signer who never signs. The
last deposit has mainnet's delay of 1,008 blocks, and the depositor takes it
back after them. In the
[devnet run](../spv-devnet-runs.md#the-vault-on-a-light-client) two wallets
share the keys of three deposits this way. They sign the payout of one, and the
depositor's wallet takes the bitcoin of another back, for which the vault pays
the deposit back.

## Watching from outside

A relayer that is down raises no alert.
[`light-status.ts`](../light-status.ts) looks at a vault once, without a key,
for anybody with a Bitcoin node of their own:

```json
{
  "zenon": { "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "chainId": 1, "domainId": 1 },
  "vault": {
    "contract": "abababababababababababababababababababababababababababababababab",
    "codeHash": "0101010101010101010101010101010101010101010101010101010101010101",
    "interface": "/opt/spv-relayer/btc_vault_light_mainnet.interface.json"
  },
  "repository": "/opt/zenon-btc-vault",
  "bitcoin": { "rpcPort": 8332, "cookie": "/var/lib/bitcoind/.cookie" },
  "limits": { "behind": 8, "silent": 360, "waiting": 180, "storage": 262144, "room": 2500, "age": 180 }
}
```

It prints what it sees and ends with status 0, or with 1 if something needs
attention or it cannot tell. With a payment's `txid` it also says what the vault
holds for it. `mostPaid` says how much of each coin the domain pays out in a
batch at most, in the coin's smallest unit, and so how large a deposit may be. A
coin with 0 there is one that Settlement does not take. A finding can pass by
itself, so one alone is no reason for an alarm. Run it on another machine than
the relayer's, every five minutes, and let it report to a monitor elsewhere each
time that all is well. This line in `crontab -e` does both:

```crontab
*/5 * * * * cd /opt/spv-relayer && timeout 4m node --import tsx flows/light-status.ts "$HOME/status.json" > "$HOME/status.log" && curl --fail --silent --max-time 20 --output /dev/null https://monitor.example/ping/vault
```

See that the first report arrives, since many monitors wait for it before they
alert anybody. Let yours alert you after a quarter of an hour without a report.
It then also notices if the watching machine is down. `status.log` has what the
program found the last time.

| Finding | What it says |
| --- | --- |
| `behind` | The client lacks more than `limits.behind` of the node's blocks |
| `silent` | No input has reached the client for more than `limits.silent` Momentums, so its clock stands. No relayer seems to run |
| `branch` | The client follows a branch that the node's chain does not hold. The finding names the client's block by its height and hash |
| `disconnected`, `node` | The node's chain does not hold the client's root, or ends below it |
| `old` | The node has seen no block for `limits.age` minutes, so it may have lost its network |
| `warning` | The node warns of something itself, in its own words |
| `waiting` | The domain's oldest input has waited for a batch for more than `limits.waiting` Momentums |
| `closed` | Settlement takes no calls |
| `unpaid` | Settlement pays nothing out of the domain. That is meant for a fault that endangers what it holds, so nobody should deposit now |
| `change` | The administrator has announced another runtime for the domain. With its hash as `knownChange` in the configuration it is no finding any more |
| `storage` | The vault has less storage quota left than `limits.storage` |
| `room` | The vault has room for fewer than `limits.room` blocks to come, so it takes no deposit |
| `module` | The contract does not hold the module of `codeHash`, or its owner can change it |

What to do about most of them is in [the table of the relayer's
alerts](#what-its-alerts-ask-for). After `silent` start a relayer, which anybody
can. `rootHash` and `tipHash` are the client's root and tip as Bitcoin's
explorers show a block, so that they can be compared without a node too.

## Known limits

- A miner with a large share of the hashrate can forge refunds on a private
  branch. With mainnet's rules one such branch costs a pool with 45 percent
  about 1,500 BTC and 22 days, and one with 40 percent 210,000 BTC. It can carry
  the refunds of all deposits whose owners take part, so
  [the price](../light-vault-design.md#what-a-forgery-costs) bounds what
  they may hold together.
- Those of the [light client](../light-client/README.md#known-limits). Above
  all, one honest relayer has to show the public chain within the delay. After a
  pause of Settlement it has that long for all the blocks that came meanwhile.
  With mainnet's rules the delay is six hours, and after two weeks, the longest
  that Settlement can be closed at a stretch, the relayer needs less than four.
- A longer chain can replace Zenon's newest Momentums. The owner's programs make
  their next call, and end, only once the last one lies a minute deep, and the
  signers let a payout out only once its authorization lies an hour deep. If a
  chain took away more than that hour, the bitcoin could be gone while the
  deposit is not in the vault.
- A refund in a block whose coinbase does not fit its proof, beyond some 4 KB,
  takes a call for every 7,936 bytes of the coinbase before it. A coinbase as
  long as a block allows takes 125 calls of 1.58 million gas each.
- A deposit comes with the proof of its funding, so the coinbase of the
  funding's block has to fit the call. Beyond 2,816 bytes the owner's program
  registers none, and the depositor takes the bitcoin back with the CSV refund.
  The pool OCEAN pays its miners from the coinbase and has the longest. The
  largest in its [last 200 blocks](../coinbase-sample/ocean-sample.json) up to
  26 December 2026 has 2,379 bytes.
- Its storage grows by one hash for every eight blocks, some 630 KB of quota a
  year, and somebody has to buy it. If nobody does, the vault takes no more
  deposits after some days. The client goes on for about half a year, until the
  room is used up.
- A domain bounds what its contracts may pay out of an asset in one batch, at
  1,000 ZNN in Zeno's own runbook, but not what goes in. `light-status.ts` shows
  that bound for each coin. The vault pays a deposit back in one call, which
  fails above that bound. So such a deposit would stay in the vault until
  Settlement's administrator raises the bound, and the owner's program hands
  none over. A larger one has to come in parts, each with a payment of its own.
  Settlement takes no ZNN or QSR at all until the administrator has set such a
  bound for that coin, and the program says so before anybody pays. By
  [Zeno's specification](https://github.com/Zeno-L2/zeno-docs/blob/dfd12b806e6a222ff18d7624bb57ca302b149947/phase-2/SPEC.md#219-withdrawal-caps-and-the-withdrawal-window)
  a domain on mainnet will also bound how much more of an asset leaves it in a
  day than has come in. If many leave at once, a refund can wait at Settlement
  for another day, and anybody can relay it then.
- The programs fit Zeno's release 0.1.1. On mainnet a batch will be [final once
  Settlement has accepted
  it](https://github.com/Zeno-L2/zeno-docs/blob/dfd12b806e6a222ff18d7624bb57ca302b149947/phase-2/SPEC.md#13-batches-and-proofs),
  and whoever relays a payment will pay it out with that, without a queue.
  `vault-withdraw.ts` waits for the one and releases the other, so it has to
  follow.
- The administrator can also pause a domain and change its runtime, which the
  [older note](../registrar-spv.md#what-remains-trusted) describes. Another
  pause stops what Settlement pays out, for two weeks at a stretch at most. What
  the vault has paid back waits for its end then, and the owner's program hands
  no deposit over. A change of the runtime is announced two days ahead at least.
  Without a payout a deposit comes back more than eight days after the payment,
  so its owner cannot get out before such a change and has to trust that
  address. A change that is announced already keeps the owner's program from
  [asking for the bitcoin](#a-deposit-and-its-refund).
- The fee is a part of the module, so it cannot follow the price of quota. The
  contract keeps the fees, since no call pays them out.
- It needs a [patch](harness/zeno-contract-values.patch) of Zeno's contract SDK,
  which stores values of up to 32 bytes. The runtime takes 16 KiB.
- The gas table that it is measured with is not final, and no release has it.
  [Proving a call](../light-vault-design.md#what-proving-a-call-costs) takes
  more than twice the work that the table assumes for its gas. If the final one
  makes up for that, `register` and `refund` no longer fit an input as they are.

## Running the tests

```sh
bash check.sh path/to/work-directory [path/to/mainnet-headers.bin [first-height]]
```

The script fetches Zeno's sources at the commits in
[`upstream.sh`](../upstream.sh), and builds the contract and two executors: one
with today's gas table, and one with the next one's
[starting values](harness/next_gas_table.py) and 2 million gas for each call,
which also cover the charge for the quota leaf after the call. Then it runs the
tests on both. The second argument is a file of mainnet's headers from block
687,456 on, which CI takes from the evidence archive. With other headers and the
first one's height it pins a root among them.
