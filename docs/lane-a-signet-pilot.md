# Lane A Signet pilot

On 21 December 2026 the Lane A adaptor swap ran its Bitcoin leg on the
public Signet. Bitcoin Core 32.1 followed the default Signet from a CI
runner. One funding transaction paid two Taproot MuSig2 vaults. The first
vault paid out through a zero-fee TRUC parent and its P2A fee child, and
the scalar in the confirmed witness opened the Zenon lock. In the second
vault the counterparty withheld its completion, and the depositor's CSV
refund confirmed at maturity. The pilot ran from `91439f6`.

[Pilot run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50832829518) ·
[Bitcoin leg](../tests/signet_lane_a_adaptor.py) ·
[Zenon leg](../research/lane-a-ptlc/lane_a_signet_test.go) ·
[Workflow](../.github/workflows/lane-a-signet.yml)

## Setup

The Bitcoin node connects only outward to Signet peers and keeps its RPC on
loopback. It starts in manual prune mode and keeps its pruned data
directory in the Actions cache.
- The first sync downloaded about 26 GB of blocks and reached the tip,
  block 336,171, in about 30 minutes.
  [First sync](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50809983164)
- Pruning then outlasted the RPC client's timeout, so the step failed after
  the node had pruned; [#174](https://github.com/edgepillar/zenon-btc-vault/pull/174)
  lengthened the timeout.
- A later run restored the cache, 4.7 GB on disk, and caught up in
  15 seconds.
  [Second sync](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50826933717)

The pilot's wallets live outside the cached directory. Its coin's key is the
repository secret `LANE_A_SIGNET_FUNDING`. A faucet paid that coin's address
10,000 sats, `tb1pzhvw538jh4mu22hk58jg67luwz6dd8tcee3mjmsxechqmkv04rfs3yyh4t`.

The Zenon leg runs on an isolated go-zenon-v1 node at `124b4ced`:
- chain ID 1777, one producer and no peers;
- a Momentum at each 10-second slot once the wall clock reaches it;
- three-hour PTLC locks.

go-zenon-v1 follows Zenon's mainnet, which has no public testnet, and
mainnet ZNN is out of scope.

## Result

| Step | Transaction or call | Block or Momentum |
| --- | --- | --- |
| Funding: two 3,000-sat vaults, a 2,000-sat sponsor coin and 1,518 sats of change; 482 sats for 240 vB | [`df2110d9…`](https://mempool.space/signet/tx/df2110d9629d2f96ba4a1c2758cb13b17d649ce7d99b05ce8c01f91431be22a7) | 336,183, 45 s after it was sent |
| Both PTLC locks | `872aaddf…`, `39e11818…` | Momentum 8 |
| Payout parent: version 3, no fee, 124 vB, a one-item key-path witness | [`00f6fcef…`](https://mempool.space/signet/tx/00f6fcef56dda0d5ae32dde3ca20144e77d67a30a5791974bb756cabc204b034) | 336,184 |
| Its P2A child: version 3, 600 sats for 153 vB | [`7a3dba87…`](https://mempool.space/signet/tx/7a3dba87c97993b33f078c3d2a8324e8304f9ecc48553dd2c773ffce5cdd755d) | 336,184 |
| Zenon unlock with the extracted scalar | `02317068…` | Momentum 12, 10,532 s before the lock's expiry |
| Payout and relayer change back to the pilot's coin | [`659c5db3…`](https://mempool.space/signet/tx/659c5db354b77b25094f6d096aba37fe1b48736368d37b7912b76d79de4ebca0), [`46eae648…`](https://mempool.space/signet/tx/46eae648d860866d81c538fe3104c13b0bf239883cd6aba4242219caedbb0221) | 336,185 |
| CSV refund: sequence 6, a three-item script-path witness, 300 sats for 129 vB, sent at tip 336,188 | [`172abfea…`](https://mempool.space/signet/tx/172abfead7da9506a4fb895701f59daee1edb5d014d061d5bba093f8f96be652) | 336,189, its maturity height, 6,370 s before the lock's expiry |
| Reclaim of the refund lock | after the node skipped to the expiry | Momentum 19 |

The relayer submitted the payout package at tip 336,183. Both transactions
reached block 336,184, 195 seconds later. The test took 4,540 seconds. The
six blocks from 336,184 to 336,189 came 239, 1,066, 238, 116, 976 and 1,800
seconds after the previous one, about twelve minutes on average. Fees came to
1,830 sats, and the pilot's coin then held 8,170 sats.

The leg also checked these controls:
- each signer's payout policy refused another amount before any nonce;
- the counterparty's peer connection refused the operator's requests;
- the node refused the unfinished witness;
- the observer refused extraction against another point;
- Zenon refused an unlock with the wrong scalar, and a reclaim before the
  expiry;
- before maturity the node refused the refund; at maturity the release
  window was closed, and the counterparty could not adapt after it aborted.

A [first attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50830341632)
stopped before it spent anything. A catch-up progress line reached the
driver's stdout, which carries its messages to the Zenon side;
[#176](https://github.com/edgepillar/zenon-btc-vault/pull/176) moved it to
stderr.

## Limits

- **Isolated Zenon leg.** The Zenon side ran on one producer without peers.
  After the Bitcoin refund confirmed, the node skipped ahead to the refund
  lock's expiry for the reclaim. A public Zenon network remains open.
- **Easy Signet conditions.** The vaults held 3,000 sats, and the fees were
  2 sat/vB in a nearly empty mempool. The run met no fee competition and no
  reorganization. Signet's blocks come from a central signer, whose mempool
  decides inclusion.
- **One runner.** Both parties and the relayer shared one runner: the
  counterparty was reached over loopback TCP, with no tunnel or TLS between
  machines.
- **Next run needs coins.** A run needs 9,000 sats at the pilot's address,
  so the next one needs another faucet coin.

The Lane A workflow rehearses the same flow on a private regtest node on
each pull request that touches it.
[Rehearsal at `91439f6`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50832836688)
To rerun the pilot:

```sh
gh workflow run lane-a-signet.yml -R edgepillar/zenon-btc-vault --ref main -f mode=pilot
```
