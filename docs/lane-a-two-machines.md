# A Lane A swap between two machines

This guide is for two operators who want to run a Lane A swap between machines of
their own: the BTC on the default Signet, the ZNN on a private Zenon network.

A [workflow](../.github/workflows/lane-a-two-machines.yml) follows it with two of
GitHub's runners, which reach each other at their public addresses. Each takes
[one operator's part](../tests/lane_a_two_machines.py), so it builds the programs
and has keys and nodes of its own. The
[seventh Signet pilot](lane-a-signet-pilot.md#seventh-pilot) was such a run. No
two people have done so yet.

The coins have no value, and the programs are an unaudited prototype for test
networks. The Zenon wallet refuses to sign for Zenon's mainnet. Run everything on
machines that hold no real coins.

The guide shows the files of an operator named `operator` who keeps them in
`~/lane-a`. [How the two programs work](architecture-decisions.md#lane-a-operators)

## What each operator needs

- A Linux machine with a synchronized clock. CI builds and runs everything on
  Ubuntu 24.04. On 31 December 2026 the programs were also built on Debian 13 and
  Fedora 45, and passed the rehearsal there
  ([run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53028367227)).
- Bitcoin Core 32.1 or later with a wallet, in step with Signet. The first sync
  downloads about 26 GB. An older one does not have the two fee estimators that
  the programs ask, so they refuse it.
- Python 3.9 or later with TLS 1.3, OpenSSL, Go 1.26.12, and Rust 1.96.0 from
  rustup.
- The same revision of this repository as the other operator.

The depositor needs no open port. The counterparty needs one for its program and
here a second one, since it also runs the pillar of the Zenon network. If nobody
can connect to its machine from outside, join the two with a VPN such as
WireGuard, as the workflow does, and use the counterparty's address there.

A swap that pays out takes half an hour to an hour. If it ends in a refund
instead, the counterparty gets its ZNN back only when the lock expires, twelve
hours after it was made.

## Build and rehearse

```sh
git clone https://github.com/edgepillar/zenon-btc-vault
git clone https://github.com/zenon-network/go-zenon
git -C go-zenon checkout b8b3abdb9f724dbffa00768713166159c633076a
cp -R zenon-btc-vault/research/lane-a-ptlc/wallet go-zenon/cmd/lane-a-wallet
mkdir -m 700 ~/lane-a ~/lane-a/bin
(cd go-zenon && go build -o ~/lane-a/bin/ ./cmd/lane-a-wallet ./cmd/znnd)
cargo +1.96.0 install --debug --locked --root ~/lane-a --path zenon-btc-vault/research/lane-a-adaptor
```

The third command picks the Zenon node's release candidate v1.0.0-rc2.
`~/lane-a/bin` then has the signer `lane-a-adaptor`, the wallet `lane-a-wallet`
and the Zenon node `znnd`. All later commands run in `zenon-btc-vault`. After an
update of the repository look here for another commit of the node, copy the
wallet and build again, because the programs ask it questions that an older one
does not know.

This rehearses a whole swap on one machine, with Bitcoin on regtest. It takes
about twelve minutes:

```sh
python3 -B -m tests.regtest_lane_a_operators --zenon-wallet ~/lane-a/bin/lane-a-wallet \
  --zenon-daemon ~/lane-a/bin/znnd ~/lane-a/bin/lane-a-adaptor "$(command -v bitcoind)" payout
```

## Each operator's own files

```sh
umask 077
mkdir ~/lane-a/state ~/lane-a/zenon
openssl rand -hex 16 > ~/lane-a/zenon.password
~/lane-a/bin/lane-a-wallet -create -keyfile ~/lane-a/zenon.key -password-file ~/lane-a/zenon.password
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=lane-a-party -keyout ~/lane-a/tls.key -out ~/lane-a/tls.pem
```

The wallet prints the operator's Zenon address. Of these files only `tls.pem`
leaves the machine. `state` serves one swap, so the next one needs a new
directory. `zenon` records what the wallet has signed with `zenon.key`, so it
stays as long as that key is in use.

## What the operators exchange

- **Certificates.** Each saves the other's `tls.pem` as `~/lane-a/peer.pem`. The
  program takes whoever holds that certificate's key for the other party, so
  compare the fingerprints by voice:
  `openssl x509 -in ~/lane-a/peer.pem -noout -fingerprint -sha256`
- **Addresses.** Both Zenon addresses, and where the counterparty listens.
- **Terms.** Both keep the same `~/lane-a/terms.json`. The programs refuse each
  other if a value differs.

These terms swap 9,000 sats for one ZNN. Apart from the amounts, the fee and the
refund's three confirmations they are those of the
[Signet pilots](lane-a-signet-pilot.md):

```json
{
  "bitcoin_genesis": "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
  "zenon_chain_id": 1777,
  "vault_sats": 9000,
  "znn_amount": "100000000",
  "znn_token": "zts1znnxxxxxxxxxxxxx9z4ulx",
  "lock_seconds": 43200,
  "feerate": 1,
  "refund": {
    "lock_confirmations": 31,
    "refund_inclusion_blocks": 3,
    "refund_confirmations": 3,
    "zenon_claim_seconds": 900,
    "bitcoin_block_seconds": 1200,
    "tolerance": 1e-6
  },
  "disclosure": {
    "funding_confirmations": 2,
    "bitcoin_inclusion_blocks": 3,
    "payout_confirmations": 1,
    "bitcoin_wait_seconds": 4800,
    "zenon_claim_seconds": 900,
    "bitcoin_block_seconds": 1200
  }
}
```

`feerate` is in sats per vB. The payout and the refund start with it or, if the
party's node expects a higher one, with that. The payout also starts with at
least one part in 81 of the vault, or one in 27 if only three blocks are left
before the refund. The depositor pays for the vault and signs only if its node
expects at most the vault's sats divided by 4,444, here two sats per vB. A node
has two estimators for that, and the higher one counts.
[Lock order](architecture-decisions.md#lane-a-lock-order),
[disclosure](architecture-decisions.md#lane-a-disclosure) and
[fees](architecture-decisions.md#lane-a-operators) explain the numbers. These
two commands show what the node expects, in BTC per 1,000 vB:

    bitcoin-cli -signet estimatesmartfee 3 economical '{"fee_rate_estimator": "block_policy"}'
    bitcoin-cli -signet estimatesmartfee 3 conservative '{"fee_rate_estimator": "mempool_policy"}'

If one of them is more than 0.00002, choose a larger vault. A node that runs
with `-blocksonly` cannot tell, and then neither party would know of a jump of
the price.

## The Zenon network

The PTLC contract is not active on Zenon's
[public testnet](https://testnet.zenon.info/llms.txt), so the operators run a
network of their own. The counterparty makes a key for its pillar, which prints a
third address:

```sh
umask 077
openssl rand -hex 16 > ~/lane-a/pillar.password
~/lane-a/bin/lane-a-wallet -create -keyfile ~/lane-a/pillar.key -password-file ~/lane-a/pillar.password
```

It then writes the genesis file, with the three addresses in the places of `z1…`:

```sh
python3 -B -m lane_a.private_zenon --terms ~/lane-a/terms.json \
  --pillar z1… --depositor z1… --counterparty z1… > ~/lane-a/genesis.json
```

The depositor gets a copy of `genesis.json`. Whoever runs the pillar decides what
this chain holds, so a swap on it shows how the programs behave and not that the
ZNN is safe.

The pillar's node reads `~/lane-a/pillar.json`:

```json
{
  "DataPath": "/home/operator/lane-a/pillar",
  "Name": "lane-a-pillar",
  "LogLevel": "warn",
  "GenesisFile": "/home/operator/lane-a/genesis.json",
  "RPC": {"EnableWS": false, "HTTPHost": "127.0.0.1", "HTTPPort": 35987},
  "Net": {"ListenHost": "0.0.0.0", "ListenPort": 35985, "Seeders": [], "BootstrapPeers": [], "MinPeers": 0},
  "Producer": {
    "Address": "z1…",
    "Index": 0,
    "KeyFilePath": "/home/operator/lane-a/pillar.key",
    "Password": "the content of pillar.password"
  }
}
```

Start it with `~/lane-a/bin/znnd --config ~/lane-a/pillar.json`. The other nodes
need its public key:

```sh
curl -s -H 'Content-Type: application/json' http://127.0.0.1:35987 \
  -d '{"jsonrpc": "2.0", "id": 1, "method": "stats.networkInfo", "params": []}' |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["result"]["self"]["publicKey"])'
```

Each operator then runs a node for its own wallet, with
`~/lane-a/bin/znnd --config ~/lane-a/znnd.json`. In `Seeders`, `203.0.113.7`
stands for the counterparty's public address. The counterparty itself puts
`127.0.0.1` there:

```json
{
  "DataPath": "/home/operator/lane-a/znnd",
  "Name": "lane-a-party",
  "LogLevel": "warn",
  "GenesisFile": "/home/operator/lane-a/genesis.json",
  "RPC": {"EnableWS": false, "HTTPHost": "127.0.0.1", "HTTPPort": 35997},
  "Net": {
    "ListenHost": "127.0.0.1",
    "ListenPort": 35995,
    "Seeders": ["enode://PUBLIC_KEY@203.0.113.7:35985"],
    "BootstrapPeers": [],
    "MinPeers": 1
  }
}
```

## The configuration

The depositor's `~/lane-a/config.json`:

```json
{
  "terms": "/home/operator/lane-a/terms.json",
  "state": "/home/operator/lane-a/state",
  "signer": "/home/operator/lane-a/bin/lane-a-adaptor",
  "rpc_port": 38332,
  "cookie": "/home/operator/.bitcoin/signet/.cookie",
  "peer": ["203.0.113.7", 9737],
  "tls": {
    "certificate": "/home/operator/lane-a/tls.pem",
    "key": "/home/operator/lane-a/tls.key",
    "peer": "/home/operator/lane-a/peer.pem"
  },
  "zenon_wallet": [
    "/home/operator/lane-a/bin/lane-a-wallet",
    "-rpc", "http://127.0.0.1:35997",
    "-chain", "1777",
    "-keyfile", "/home/operator/lane-a/zenon.key",
    "-password-file", "/home/operator/lane-a/zenon.password",
    "-state", "/home/operator/lane-a/zenon"
  ]
}
```

The counterparty's is the same, except that `"listen": ["0.0.0.0", 9737]` takes
the place of `peer`. Strangers cannot authenticate on that port, but they can
keep it busy. A firewall should admit only the depositor's address there and on
the pillar's port 35985.

Four settings are optional:

| Setting | Default | Meaning |
| --- | --- | --- |
| `poll_seconds` | 5 | How often the program looks at its nodes. |
| `bitcoin_peers` | 3 | How many peers have to confirm that the Bitcoin node has the latest block. |
| `zenon_lag_seconds` | 120 | How many seconds the last Momentum may lie before or after the machine's time. |
| `plasma_margin` | 2 | How many times the plasma of its claim the depositor's account needs before it signs. The claim then offers that much for its place, or more. |

Only QSR that the account itself has fused counts for the plasma, as on this
network, since others could take theirs back. If you fuse some from another
address of yours, add `-plasma-owner` and that address to the wallet's command.

## The swap

The depositor's wallet needs the vault's sats and the funding's fee. That is
twice the agreed rate, or more if the node expects a higher one. For these terms
10,000 sats are enough. This prints an address for them:

```sh
python3 -B -m lane_a.depositor --config ~/lane-a/config.json --address
```

When a block holds that coin, start both programs. The depositor's waits up to
five minutes for the counterparty's:

```sh
python3 -B -m lane_a.counterparty --config ~/lane-a/config.json 2>> ~/lane-a/swap.log
```

```sh
python3 -B -m lane_a.depositor --config ~/lane-a/config.json 2>> ~/lane-a/swap.log
```

The logs show how far the swap has come:

| When | Depositor | Counterparty |
| --- | --- | --- |
| At the start | | `LISTENING` |
| Some seconds later | `FUNDING_SENT` | |
| With the next block | `FUNDED` | `VAULT_ACCEPTED` |
| After one or two Momentums | | `LOCKED` |
| After 31 Momentums, some five minutes | `LOCK_ACCEPTED`, `SIGNED` | `SIGNED` |
| When the funding has two confirmations | | `PAYOUT_SENT`, and again with each higher fee |
| With the next block | | `PAID` |
| 31 Momentums after the payout appeared | `CLAIMED` | |

`WAITING` gives the reason for a wait. The first one is mostly for the block
with the funding. If that takes hours, its fee has become too low. Nothing is
lost then, since the refund counts from that block on, and the counterparty has
locked nothing yet. If the depositor does not sign or the payout does not come,
the depositor's log ends with `REFUND_SENT` and `REFUNDED`, and the
counterparty's with `WAITING_TO_RECLAIM` and, half a day later, `RECLAIMED`.

`NODES_ALONE` after the signature means that for ten minutes one of the party's
nodes has had no peers, has been behind its network, or for Zenon has been down.
Act on it at once: the counterparty has a few blocks for its payout, and the
depositor has to see that before the lock expires. Connect or restart the node.
The program goes on by itself, and logs `NODES_BACK` then.

## If a program or a machine stops

Start the nodes again, and then the program with `--resume`. It goes on from
`state`, so never delete, copy or restore that directory during a swap. Leave
`terms.json` and the Zenon key as they are until both programs have ended, since
a program refuses to go on with others. To try a restart, end a program with
`kill -KILL` and its nodes too.
[What is left to do after a restart](architecture-decisions.md#lane-a-operators)

Keep the same Bitcoin node as well. The key of the refund is only in the
depositor's wallet `depositor-refund`, and the refund goes to `depositor`, where
the change is too. The key of the payout is only in the counterparty's wallet
`counterparty`. So copy them to another disk as soon as the log shows
`FUNDING_SENT` or `VAULT_ACCEPTED`:

    bitcoin-cli -signet -rpcwallet=depositor-refund backupwallet "$PWD/depositor-refund.dat"
    bitcoin-cli -signet -rpcwallet=depositor backupwallet "$PWD/depositor.dat"

If the node is lost, let another one catch up with the chain. Give it the
wallets under the same names before the program starts again:

    bitcoin-cli -signet restorewallet depositor-refund "$PWD/depositor-refund.dat"
    bitcoin-cli -signet restorewallet depositor "$PWD/depositor.dat"

The counterparty does the same with `counterparty`. A program whose node lacks
the key logs `KEY_MISSING`. A depositor that has not signed yet stops then.
Otherwise the program goes on, since it can still get the ZNN without the key,
and it uses the wallet as soon as the node has it.

A program that fails before `state/swap.json` exists has not begun the swap. Its
last line names the cause, such as a missing file. Put that right and start it
without `--resume`.

Both parties have a deadline once they have signed:
- The counterparty has to get its payout into a block before the depositor's
  refund, six blocks after the funding.
- The depositor has to claim the ZNN before the lock expires, twelve hours after
  it was made.

### If a longer chain drops the funding

The depositor's log then says `The funding is in no block any more`, and the
program gives it to the node again. A place can cost more by now. Once the
depositor has signed, the funding has to come back early enough before the lock
expires for six more blocks and the refund. Otherwise the counterparty can take
its ZNN back and still get the vault. So if the next blocks leave the funding
out, raise its fee. This spends the wallet's other coins and the change, and
pays 60 sats per vB for both transactions:

    address=$(bitcoin-cli -signet -rpcwallet=depositor getnewaddress)
    bitcoin-cli -signet -rpcwallet=depositor sendall "[\"$address\"]" null unset 60

### If the private directory is lost

Without `state` nobody can go on with the swap. What is left are the copies of
the Bitcoin wallets. So keep copies of the Zenon key file, its password and the
log as well. With them each party brings its own side back by hand, if the other
one has not taken it.

The depositor gives its wallets to a node, and waits until this shows the vault,
which takes six confirmations:

    bitcoin-cli -signet -rpcwallet=depositor-refund listunspent 6

Then these commands make the refund and send it, with the `txid` and `vout` that
it showed. The amount is the vault's less the fee for some 130 vB:

    address=$(bitcoin-cli -signet -rpcwallet=depositor getnewaddress)
    psbt=$(bitcoin-cli -signet createpsbt '[{"txid": "TXID", "vout": VOUT, "sequence": 6}]' "[{\"$address\": AMOUNT}]")
    bitcoin-cli -signet -rpcwallet=depositor-refund walletprocesspsbt "$psbt"
    bitcoin-cli -signet sendrawtransaction HEX

`HEX` is in the answer of the third one. To raise the fee before a block has the
refund, do the same with a smaller amount. If nothing shows the vault, something
has spent it. If that was the payout, the BTC are the counterparty's, and the
ZNN stay in the lock, since only `state` had what opens it.

The counterparty finds `ptlc_id` and `expiry` in its log beside `LOCKED`. Once
that time is over, which `date -d @EXPIRY` shows, its wallet takes the ZNN back:

    ~/lane-a/bin/lane-a-wallet -rpc http://127.0.0.1:35997 -chain 1777 -keyfile ~/lane-a/zenon.key \
      -password-file ~/lane-a/zenon.password -state ~/lane-a/zenon -reclaim PTLC_ID

If the log also has `PAYOUT_SENT`, the payout can still come into a block, and
its sats are then in `counterparty`. A counterparty that gets both sides owes the
depositor the ZNN. The operators have to settle that between them.

## The outcome

Each program ends with one line of JSON:

| Status | Meaning |
| --- | --- |
| `paid`, `claimed` | The swap went through. |
| `refunded`, `reclaimed` | Each party has its own coins again. |
| `nothing_locked`, `never_locked` | The counterparty's ZNN never left its wallet. |
| `lost` | The party missed its deadline, and the other has both sides. |

A counterparty that has lost track of its lock in a crash looks for it first. It
says `nothing_locked` only once that is as deep in the Zenon chain as a lock has
to be, which can take five minutes with the terms above.

A program ends once its payout or its refund has the confirmations that the
terms ask for. If a longer chain drops that block later and the transaction does
not come back in the next blocks, start the program again with `--resume`. It
sends the transaction again. A depositor that came too late for the ZNN says
`lost` only once the payout is as deep as its refund would have to be. If a
longer chain drops the payout before that, the refund can still win.

If the depositor's `claimed` also names a `refund`, that can bring its BTC back
as well, and then it has both sides. This takes two faults at once: no block
took the payout before the refund opened, and the depositor's Zenon node was
down. If the counterparty's `reclaimed` also names a `payout`, that brings it
the BTC as well, or still can. This happens when no block has room for the
payout until the lock expires and the depositor does not see it, or when the
depositor is away until then. In both cases the operators have to settle it
between them. A counterparty that says `lost` and names a `payout` has given up
just before its node learned that the depositor had opened the lock in time. The
payout is then due, and can still bring it the BTC.

If the depositor's outcome is `lost` and the counterparty's program had ended
with `paid` before the lock expired, the ZNN are still in the lock. Only the
counterparty can take them back. Its program does so when it is started again
with `--resume`.

The counterparty's sats are in its node's wallet `counterparty`. The depositor's
change and refund are in `depositor`.

A record of the run needs the revision, `terms.json`, both logs and both
outcomes. They name transactions but no keys. `state`, `zenon`, the key and
password files and `pillar.json` stay private.
