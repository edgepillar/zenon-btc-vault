# Running the SPV-checked vault

**This is the older one of two vaults.** It takes no new features. For a new
deployment take the [vault on a light client](contract-light-client/README.md),
whose page says how to run it.

This page is for someone who wants to run the
[SPV-checked vault](contract-spv/src/lib.rs) on a network of their own: how to
prepare a deployment, how to keep its relayer going, what each alert asks for,
and how an owner deposits and gets a refund. The [design note](registrar-spv.md) gives the
reasons.

The vault is a research prototype without an independent audit. Its programs
have run on isolated devnets with regtest coins. Do not put real funds into it.
It needs a domain that lets an input use 100 million gas, as on Zeno's devnet
today. The domains with validity proofs that Zeno plans for its mainnet
[allow far less](registrar-spv.md#a-domain-with-validity-proofs), and only the
newer vault fits there.

## Who runs what

| Who | Program | What depends on it |
| --- | --- | --- |
| At least one relayer | [`spv-relayer-service.ts`](spv-relayer-service.ts) under systemd | Every deposit. The vault believes the heaviest chain that anyone shows it, so somebody honest has to show it the public one in time |
| Each owner of a deposit | [`spv-deposit.ts`](spv-deposit.ts), and [`spv-refund.ts`](spv-refund.ts) once the bitcoin has gone back | That owner's deposit |
| Anyone | None | A funding can be admitted, and storage quota bought, from any account |

Several relayers can serve one vault without knowing each other. If another one
is faster, a relayer's call may revert, and it goes on without an alert.
[One of them can stand by](#the-relayer) for the other.

No program of this vault takes the owner's authorization of a payout, or tells
whoever releases the bitcoin when that is safe. The owner calls `authorize`
with a tool of its own. The one who releases has to see the authorization in a
batch that Settlement has finalized, the payment unspent on a node of its own,
and enough blocks left before the owner could take the bitcoin back. The
[vault on a light client](contract-light-client/README.md#a-payout) has programs
for both.

## Before a deployment

1. Choose the constants of the module.
   [Mainnet parameters](registrar-spv.md#mainnet-parameters) says what each has
   to cover. The repository plays mainnet's own blocks against a vault that
   takes 1,700 headers in a call, with a checkpoint 576 blocks deep, a
   checkpoint delay of 360 Momentums and a proposal life of 720. The fixture's
   `CSV_DELAY` of six blocks is too short for a payout on mainnet. The
   configurations below take a week, 1,008 blocks.
2. Pin a recent block as the first checkpoint.
   [`checkpoint_pin.rs`](vault-spv/examples/checkpoint_pin.rs) derives the
   constants from the real headers. Take the height and the chain work from a
   node that you trust.
3. Build the module with [`check.sh`](contract-spv/check.sh), which also runs
   its tests. Let somebody else build it too and compare the hash.
4. Deploy it with the immutable policy. Its contract ID is part of every
   funding, so nothing moves to another deployment later.
5. Buy storage quota for it: about 105 KB for a year of checkpoint hashes, and
   704 bytes for each deposit, besides what refunds take.

## The relayer

[`spv-relayer@.service`](spv-relayer@.service) is a systemd template with one
instance for each vault. Its comments say how to install it, encrypt the key's
password and the webhook's token, and check a configuration before it runs. How
the programs of both vaults get to `/opt/spv-relayer`, [the other vault's
page](contract-light-client/README.md#installing-the-programs) says. A
configuration for the vault above:

```json
{
  "zenon": {
    "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "executor": "http://127.0.0.1:36004",
    "chainId": 1, "domainId": 1
  },
  "vault": {
    "contract": "abababababababababababababababababababababababababababababababab",
    "interface": "/opt/spv-relayer/multi_asset_vault_spv.interface.json", "firstCheckpoint": 979560,
    "parameters": { "maxHeaders": 1700, "depth": 576, "delay": 360, "life": 720 }
  },
  "key": {
    "file": "/etc/spv-relayer/first/key.json", "passwordCredential": "relayer-password", "index": 0,
    "address": "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  },
  "repository": "/opt/zenon-btc-vault",
  "bitcoin": [
    { "rpcPort": 8332, "cookie": "/var/lib/bitcoind/.cookie" },
    { "rpcPort": 18332, "cookie": "/var/lib/bitcoind-second/.cookie" }
  ],
  "refresh": 48, "intervalMs": 60000, "lagAlert": 3, "plasmaLimit": "92100000",
  "budget": { "gasPerDay": 3000000000, "state": "/var/lib/spv-relayer/first/budget.json" },
  "alert": [
    "/usr/bin/python3", "-I", "-B", "/opt/zenon-btc-vault/vault_evidence/spv_alert.py", "/etc/spv-relayer/first/webhook.json"
  ],
  "storageAlert": 8640,
  "heartbeat": {
    "command": [
      "/usr/bin/curl", "--fail", "--silent", "--max-time", "20", "--output", "/dev/null", "https://monitor.example/ping/first"
    ],
    "everyMs": 300000
  }
}
```

- **Its account.** Only this process may use it. Calls in chunks cost ZNN for
  each byte, on the devnet 0.00001. A usual day takes about 160 KB, which is 1.6
  ZNN at that price, and the day after a week without calls 2.4 MB, which is 24.
  Settlement's administrator can change the price. Send the ZNN to the account,
  and the service receives it by itself. One chunk needs the plasma of 514 fused
  QSR at the lowest price. Others can push that price up, and the relayer then
  pays it as far as its fused QSR goes. Fused QSR is not spent, so fuse many
  times as much. With 5,000 QSR the calls land until the price is above nine
  times the lowest one. Count only what you have fused yourself, since others
  can fuse QSR for the account and take it back.
- **Its Bitcoin nodes.** Use at least two that find their peers in different
  ways. The relayer follows the heaviest chain that holds the vault's checkpoint
  and says which node differs. It reads headers alone, so they may be pruned.
  Bitcoin Core writes its cookie for its own user alone. With
  `-rpccookieperms=group` the node's group can read it too. Name that group with
  `SupplementaryGroups=` in the drop-in, and let it into the node's directory.
- **An executor of your own** is optional. With one the relayer sees calls while
  nobody settles the domain, and answers in time. Its configuration has to name
  a pillar that does not settle this domain, or it halts at the first batch that
  was cut otherwise.
- **Its budget** bounds what a day may cost. At a depth of 576 blocks a usual
  day takes about 200 million gas, but the day after a week without calls 2.8
  billion, since every call then carries up to 1,643 headers. A smaller budget
  does not save that gas: with one billion a day the checkpoint is in step after
  3.5 days instead of 1.1, and with 400 million never, while each call stays as
  long. A spent budget never holds back an answer to a foreign chain.
- **A sign of life.** Every alert comes from this machine, so if it or its
  network is down, none does. The service therefore runs `heartbeat` after it
  has read the vault, here at most every five minutes. Let a monitor elsewhere
  alert you when the signs stop.
- **A second relayer** on another machine, with an account, nodes and a network
  of its own, keeps the vault safe while the first is down. The two need not
  know of each other, but when both make the same call, one of them pays for
  nothing. With `"standby": 60` in its configuration the second one leaves each
  call that can wait to the first for 60 Momentums, about ten minutes. It still
  answers a foreign chain at once. Give both the same `refresh`.

## What each alert asks for

An alert is posted once when it begins and once when it ends. A relayer that
starts again posts what still holds once more, but not the end of what has
passed meanwhile.

| Alert | What it says | What to do |
| --- | --- | --- |
| `behind` | The vault has seen a chain at least as heavy as the node's | Act within the checkpoint delay. See whether your nodes are up to date. If they are, somebody shows the vault a private branch, and every relayer has to stay up until the public chain outweighs it |
| `disconnected` | No node's chain holds the vault's checkpoint | Compare the checkpoint with other nodes. If yours are wrong, repair them. If the vault is, its checkpoint is on another branch for good, and nobody should deposit any more |
| `node-1-failed`, `node-1-below`, `node-1-disconnected`, `node-1-branch`, `node-1-lagging` | One of several nodes is down, short, on another chain, or behind | Repair it. The relayer goes on with the others |
| `budget` | The day's gas is used up | See what used it. If the calls were normal, raise `gasPerDay`, above all after a pause |
| `storage` | The vault has less storage quota left than `storageAlert` | Buy quota for the vault. Anyone can |
| `quota` | The next call needs more quota than the vault has | Buy quota now. Until then the relayer only shows its chain, and the checkpoint soon stands still |
| `paused` | Settlement does not take calls, or none in chunks | Nothing helps but waiting. Make sure that the relayer runs when the pause ends |
| `unsettled` | Inputs have waited for a batch for a whole checkpoint delay | The domain's executor is down. Without an executor of your own the relayer is blind until it is back |
| `executor` | Your own executor is down, behind or stands still | Read its log. If it halted at a batch, remove its data and let it start over, under another pillar's name |
| `gateway` | The domain's gateway shows no state | The relayer goes on with your own executor. Tell the domain's operator |
| `funds` | The relayer's ZNN pays for fewer than 20 of its longest calls | Send ZNN to the account that the alert names |
| `plasma` | The relayer's fused QSR gives less than twice what one block of its longest call takes at the present price | Fuse more QSR for the account that the alert names. If the price has risen, somebody may be keeping the relayer out |
| `stepped-in` | A standby has made a call that it left to the first relayer for as long as `standby` says | See why the first relayer does not make its calls. If it does, but later, raise `standby` |
| `round-failed` | A round failed, with the reason | The service tries again after its interval. If it stays, read the reason |
| `unit-failed` | systemd has given up on the service | Exit status 78 means its configuration, key or budget file, and 1 can mean that its Zenon node or gateway did not answer five starts in a row. The relayer does nothing until somebody starts it again |

## An owner's deposit

The owner agrees with whoever releases the bitcoin on the payout's recipient and
on the key of its cooperative release. The refund key is the owner's own, and
all three are x-only keys. [`spv-deposit.ts`](spv-deposit.ts) takes them with
the vault that the owner has chosen:

```json
{
  "zenon": { "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "chainId": 1, "domainId": 1 },
  "vault": {
    "contract": "abababababababababababababababababababababababababababababababab",
    "codeHash": "0101010101010101010101010101010101010101010101010101010101010101",
    "interface": "multi_asset_vault_spv.interface.json", "firstCheckpoint": 979560,
    "parameters": { "maxHeaders": 1700, "depth": 576, "confirmations": 6, "csvDelay": 1008, "admissionFee": "100000000" }
  },
  "network": "example",
  "key": {
    "file": "owner.key.json", "passwordFile": "owner.password", "index": 0,
    "address": "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  },
  "repository": "/opt/zenon-btc-vault",
  "bitcoin": { "rpcPort": 8332, "cookie": "/var/lib/bitcoind/.cookie" },
  "deposit": {
    "asset": "ZNN", "amount": 1250000,
    "recipient": "4242424242424242424242424242424242424242424242424242424242424242",
    "refundKey": "1111111111111111111111111111111111111111111111111111111111111111",
    "cooperativeKey": "2222222222222222222222222222222222222222222222222222222222222222"
  },
  "confirmations": 12, "intervalMs": 60000, "plasmaLimit": "95100000"
}
```

`codeHash` is the hash of the module that the owner has built or reviewed, and
`network` the name of the domain's network. Start it in `/opt/spv-relayer` with
`node --import tsx flows/spv-deposit.ts deposit.json`. The program checks that
the contract holds this module and that nobody can change it, that the vault
follows the node's chain, and that a relayer keeps it moving. Then it prints
what the owner's wallet has to pay. With Bitcoin Core both go into one
transaction, the change behind them:

```bash
bitcoin-cli -named send outputs='[{"bc1p...": "0.01250000"}, {"data": "..."}]' options='{"change_position": 2}'
```

Do not raise the fee of this transaction with `bumpfee`. That can put the change
first, and the vault takes only an output at the first place. Send the same
`outputs` again at a higher `fee_rate`, with the coins of the first transaction
as `inputs` in the `options`, `"add_inputs": true` and the same
`change_position`.

Add the transaction's `txid` to `deposit` and start the program again. It proves
the bitcoin to the vault, which takes one ZNN for that here, and hands the
deposit over once the bitcoin has as many confirmations as `confirmations` says.
If the wallet replaces the transaction by one with a higher fee, name the new
one. The program can be stopped and started again at any time. A run that starts
right after one that has just made a call can make it again. The vault then
refuses the second one, and what came with it comes back.

The refund key is the only way back to the bitcoin if no payout comes, so keep
it safe. The program never asks for its secret. If the transaction does not pay
what the program printed, no vault takes it, and the program says so. The
bitcoin comes back with the refund key after the CSV delay.

The owner's node may be pruned, and it needs no transaction index. It has to
keep the block of the payment until the vault holds the deposit, and that of the
refund until the vault has paid it back. With `prune=10000` a node keeps about a
month of mainnet's blocks.

## An owner's refund

An owner whose payout did not come takes the bitcoin back with its CSV refund.
Then this program gets the deposit from the vault:

```json
{
  "zenon": { "node": "ws://127.0.0.1:35998", "gateway": "https://gateway.example", "chainId": 1, "domainId": 1 },
  "vault": {
    "contract": "abababababababababababababababababababababababababababababababab",
    "interface": "multi_asset_vault_spv.interface.json", "firstCheckpoint": 979560,
    "parameters": {
      "maxHeaders": 1700, "depth": 576, "confirmations": 7, "deliveryDelay": 360, "claimLife": 720, "moveDelay": 60
    }
  },
  "key": {
    "file": "owner.key.json", "passwordFile": "owner.password", "index": 0,
    "address": "z1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  },
  "repository": "/opt/zenon-btc-vault",
  "bitcoin": { "rpcPort": 8332, "cookie": "/var/lib/bitcoind/.cookie" },
  "deposit": { "txid": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "vout": 0 },
  "refunds": ["efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"],
  "intervalMs": 60000, "plasmaLimit": "95100000"
}
```

Start it with `node --import tsx flows/spv-refund.ts refund.json` before or
after the refund has confirmed, and let it run until it ends. It says what it
waits for. It can be stopped and started again at any time. If a refund was
replaced by one with a higher fee, name both. Once the vault has paid, the
domain's executor sends the deposit on to the owner's account after the domain's
withdrawal delay, and the owner receives it there with any wallet.

The owner's account needs fused QSR for the plasma of its calls, about 280 for
one of 8 KB at the lowest price, and ZNN while the refund lies far above the
checkpoint, since long calls go in chunks. Once the checkpoint has passed the
refund, the calls are short and no longer depend on the relayer.
