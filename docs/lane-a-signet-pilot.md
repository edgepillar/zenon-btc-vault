# Lane A Signet pilots

This page is about the swap. The vault on a light client has also
[followed the public Signet](../research/zeno-multi-asset-vault/spv-devnet-runs.md#on-the-public-signet),
twice, with the coins that these pilots left.

On 21 and 22 December 2026 the Lane A adaptor swap ran its Bitcoin leg on
the public Signet seven times. Bitcoin Core 32.1 followed the default Signet
on CI runners.

In the first three runs a single program played both parties, and one funding
transaction paid two Taproot MuSig2 vaults.
The first vault paid out through a zero-fee TRUC parent and its P2A fee
child, and the scalar in the confirmed witness opened the Zenon lock. In the
second vault the counterparty withheld its completion, and the depositor's
CSV refund confirmed at maturity.

The [second pilot](#second-pilot) added a fee bump that the public network
relayed, and mutual TLS between the two parties. The
[third](#third-pilot) used Zenon locks long enough to protect the depositor, and
gave the counterparty a system user of its own.

In the [fourth](#fourth-pilot) each party had its own program and its own
Bitcoin node, and one vault paid out. Both programs were killed on the way and
went on from their own files.

In the [fifth](#fifth-pilot) the counterparty's program was killed before it
could send the payout, and both parties got back what they had put in. Each also
had its own Zenon wallet and Zenon node.

In the [sixth](#sixth-pilot) both programs were killed together with their
Bitcoin nodes, and the payout had the form that it has today. In the
[seventh](#seventh-pilot) each operator had a machine of its own and followed the
[guide](lane-a-two-machines.md).

| Pilot | Revision | Rehearsal on regtest |
| --- | --- | --- |
| [First](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50832829518) | `91439f6` | [Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50832836688) |
| [Second](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50901021361) | `2e67afa` | [Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50901032712) |
| [Third](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50930884612) | `902d065` | [Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50930955198) |
| [Fourth](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50974125448) | `d65dbc7` | [Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50973985500) |
| [Fifth](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50999054577) | `1a1bade` | [Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50998995804) |
| [Sixth](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51027144483) | `e1cd2d8` | [Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51027073800) |
| [Seventh](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51052236867) | `e374f0c` | [Run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51047791875) |

The code of the first three, as of the third:
[Bitcoin leg](https://github.com/edgepillar/zenon-btc-vault/blob/902d06569350177c5e69e16328c64072b8325f28/tests/signet_lane_a_adaptor.py) ·
[Zenon leg](https://github.com/edgepillar/zenon-btc-vault/blob/902d06569350177c5e69e16328c64072b8325f28/research/lane-a-ptlc/lane_a_signet_test.go) ·
[Workflow](https://github.com/edgepillar/zenon-btc-vault/blob/902d06569350177c5e69e16328c64072b8325f28/.github/workflows/lane-a-signet.yml)

The code of the fourth:
[Bitcoin side](https://github.com/edgepillar/zenon-btc-vault/blob/d65dbc7bb6922d7e94de3ad386aff14ed0321234/tests/signet_lane_a_operators.py) ·
[Zenon side](https://github.com/edgepillar/zenon-btc-vault/blob/d65dbc7bb6922d7e94de3ad386aff14ed0321234/research/lane-a-ptlc/lane_a_operators_test.go) ·
[Workflow](https://github.com/edgepillar/zenon-btc-vault/blob/d65dbc7bb6922d7e94de3ad386aff14ed0321234/.github/workflows/lane-a-signet.yml)

The code of the fifth:
[Bitcoin side](https://github.com/edgepillar/zenon-btc-vault/blob/1a1bade08e33f62bf717f585e9cc3490938f2b71/tests/signet_lane_a_operators.py) ·
[Zenon side](https://github.com/edgepillar/zenon-btc-vault/blob/1a1bade08e33f62bf717f585e9cc3490938f2b71/research/lane-a-ptlc/lane_a_operators_test.go) ·
[Zenon wallet](https://github.com/edgepillar/zenon-btc-vault/blob/1a1bade08e33f62bf717f585e9cc3490938f2b71/research/lane-a-ptlc/wallet/main.go) ·
[Workflow](https://github.com/edgepillar/zenon-btc-vault/blob/1a1bade08e33f62bf717f585e9cc3490938f2b71/.github/workflows/lane-a-signet.yml)

The code of the sixth:
[Bitcoin side](https://github.com/edgepillar/zenon-btc-vault/blob/e1cd2d890a54b6c1fd47f1303ddc91a67eb37fc0/tests/signet_lane_a_operators.py) ·
[Zenon side](https://github.com/edgepillar/zenon-btc-vault/blob/e1cd2d890a54b6c1fd47f1303ddc91a67eb37fc0/research/lane-a-ptlc/lane_a_operators_test.go) ·
[Zenon wallet](https://github.com/edgepillar/zenon-btc-vault/blob/e1cd2d890a54b6c1fd47f1303ddc91a67eb37fc0/research/lane-a-ptlc/wallet/main.go) ·
[Workflow](https://github.com/edgepillar/zenon-btc-vault/blob/e1cd2d890a54b6c1fd47f1303ddc91a67eb37fc0/.github/workflows/lane-a-signet.yml)

The code of the seventh:
[Guide](https://github.com/edgepillar/zenon-btc-vault/blob/e374f0c649d52fe93e9235603173d9639b3f1fb2/docs/lane-a-two-machines.md) ·
[Each operator's part](https://github.com/edgepillar/zenon-btc-vault/blob/e374f0c649d52fe93e9235603173d9639b3f1fb2/tests/lane_a_two_machines.py) ·
[Workflow](https://github.com/edgepillar/zenon-btc-vault/blob/e374f0c649d52fe93e9235603173d9639b3f1fb2/.github/workflows/lane-a-two-machines.yml)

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

The Zenon leg ran on an isolated network of go-zenon-v1 at `124b4ced`:
- chain ID 1777 and one producer;
- a Momentum at each 10-second slot once the wall clock reaches it;
- PTLC locks of three hours in the first two pilots and twelve in the others;
- since the fifth pilot, a node for each party that gets the chain from the
  producer;
- in the first six pilots nodes of one Go test, and in the seventh go-zenon-v1's
  own daemon.

Mainnet ZNN is out of scope. Zenon's
[public testnet](https://testnet.zenon.info/llms.txt), chain 73404, runs
go-zenon-v1 too, but on 22 December 2026 the PTLC contract was not active there.

## First pilot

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

## Second pilot

The second run changed two things. The relayer first submitted the package
with a cheap fee child, and a minute later replaced that child with one that
paid four times as much; the signed parent stayed as it was. And the
counterparty ran in a network namespace of its own, which the depositor
reached only over mutual TLS 1.3.

| Step | Transaction or call | Block or Momentum |
| --- | --- | --- |
| Funding from the four coins that the first pilot left: two 2,500-sat vaults and a 2,000-sat sponsor coin; 1,170 sats for 370 vB | [`5eba19bb…`](https://mempool.space/signet/tx/5eba19bb5d54aad7250fde116d53d19934c56b4d69af2bf5d984aa3b7459668f) | 336,209, 375 s after it was sent |
| Both PTLC locks | `98a2632c…`, `c21b65cc…` | Momentum 8 |
| Payout parent: version 3, no fee, 124 vB | [`d3bd38b7…`](https://mempool.space/signet/tx/d3bd38b777fbf6f7110157b152b9b16c8f1d04488251e9a1d58b11de1d542249) | 336,210 |
| First P2A child: 300 sats for 153 vB | `9d12e535…` | replaced after a minute, never confirmed |
| Its replacement: 1,200 sats for 153 vB | [`0b322611…`](https://mempool.space/signet/tx/0b322611d78461354dcaf847a6614dd3f4ee1c6052e7e9096934d38363f30a48) | 336,210 |
| Zenon unlock with the extracted scalar | `4d82f51f…` | Momentum 12, 9,382 s before the lock's expiry |
| Payout and relayer change back to the pilot's address | [`054f3213…`](https://mempool.space/signet/tx/054f3213cab94033db8665cdf883e85cec9fb5089e897af15b0d1ecc8dd041ee), [`0f39824e…`](https://mempool.space/signet/tx/0f39824e7639650993895ff5e2923127baa4d9b346de8acf1756f68224d97d78) | 336,211 |
| CSV refund: sequence 6, 300 sats for 129 vB, sent at tip 336,214 | [`bb54419c…`](https://mempool.space/signet/tx/bb54419cb2b0bfa4ca3b92b77fdc25955c6ac52ba85f8edfea88cbbe0b49e136) | 336,215, its maturity height, 4,155 s before the lock's expiry |
| Reclaim of the refund lock | after the node skipped to the expiry | Momentum 19 |

**The replacement crossed the network.** The pilot's node dropped the first
child and kept the parent. The independent Signet node behind mempool.space
saw the first child and, 50 seconds later, its replacement, and the miner's
block held the replacement. The package as a whole paid about 1.1 sat/vB
before the bump and 4.3 sat/vB after it.

**Blocks came more slowly.** The six blocks from 336,210 to 336,215 came
1,309, 688, 853, 1,800, 1,175 and 838 seconds after the previous one, about
eighteen minutes on average. The payout confirmed 1,350 seconds after its
submission, well within the hour that the disclosure budget plans, and the
test took 7,075 seconds. Fees came to 3,118 sats.

The controls of the first pilot held again. Before the swap each counterparty
also refused a stranger's certificate and a connection without TLS.

The run also showed why two changes were needed:
- The funding took longer than five minutes to confirm. The first pilot kept
  one connection to the counterparty open across that wait, and the party
  closes a connection after five minutes without a request. Each request now
  opens its own. [#178](https://github.com/edgepillar/zenon-btc-vault/pull/178)
- A [first attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50898144599)
  stopped before it spent anything, because the wallet did not know coins
  that had confirmed more than two hours before its key was imported. The
  node now adds their amounts and scripts from its UTXO set.
  [#180](https://github.com/edgepillar/zenon-btc-vault/pull/180)

## Third pilot

The first two pilots locked the ZNN for three hours, too short to protect the
depositor from a counterparty that waits for the lock to expire. The third
locked it for twelve. Before the depositor signed for either vault, it checked
that the lock outlasts its refund, and it refused a lock at the exact limit,
about ten hours. [Lane A lock order](architecture-decisions.md#lane-a-lock-order)

The counterparty ran as another system user, with its own copy of the signer,
its own keys and its own network namespace. Neither party could read the
other's private files.

| Step | Transaction or call | Block or Momentum |
| --- | --- | --- |
| Funding: two 1,200-sat vaults and a 1,700-sat sponsor coin; 952 sats for 312 vB | [`bfb8e95d…`](https://mempool.space/signet/tx/bfb8e95d9daff67ba1159a7d95f32a78cde77eb9bf21c26a0a996a4b8936eacc) | 336,218, 1,305 s after it was sent |
| Both PTLC locks, for twelve hours | `1670f13f…`, `fed0c93f…` | Momentum 8 |
| Payout parent: version 3, no fee, 124 vB | [`eb7fa0e1…`](https://mempool.space/signet/tx/eb7fa0e183427d27b4ce236df9125108db24bb28334db7dd4e05cf927dab5634) | 336,219 |
| First P2A child: 300 sats for 153 vB | `bfb47599…` | replaced after a minute, never confirmed |
| Its replacement: 1,000 sats for 153 vB | [`b9f9386f…`](https://mempool.space/signet/tx/b9f9386f12881f2f889ded48e47292e6dc5fcd04b01cd51feb30dd3625fe8e0b) | 336,219 |
| Zenon unlock with the extracted scalar | `5e908a2b…` | Momentum 12, 41,974 s before the lock's expiry |
| Payout and relayer change back to the pilot's address | [`b0c0c60c…`](https://mempool.space/signet/tx/b0c0c60c5938baa526cbf97c199a889a45fa206fa2ec01c92fac393b8313c677), [`4bc5d599…`](https://mempool.space/signet/tx/4bc5d5997e2611e66f54688b779313580f53b2570166306bb3836803609484b9) | 336,220 |
| CSV refund: sequence 6, 300 sats for 129 vB, sent at tip 336,223 | [`9112c2d0…`](https://mempool.space/signet/tx/9112c2d0fb1e5a8108fc66f93da1d3ffeaebe9499f61a7fa5cd6b24dc8e742ce) | 336,224, its maturity height, 38,620 s before the lock's expiry |
| Reclaim of the refund lock | after the node skipped to the expiry | Momentum 19 |

The refund confirmed nearly eleven hours before the lock's expiry; in the
second pilot that margin was 69 minutes. The replacement of the fee child
reached mempool.space's node 51 seconds after the first child. The six blocks
from 336,219 to 336,224 came 1,128, 953, 443, 1,122, 150 and 782 seconds after
the previous one. The test took 5,950 seconds, and fees came to 2,700 sats.

## Fourth pilot

The fourth run was a swap between the two
[operators' programs](architecture-decisions.md#lane-a-operators). Each party
had a Bitcoin node of its own. A third node paid both parties at the start and
checked the result at the end. All three started from a copy of the synced
chain and found their own peers, four to seven each, so the parties saw each
other's transactions only through the public network.

| Step | Transaction or call | Block or Momentum |
| --- | --- | --- |
| A coin for each party, 983 and 1,100 sats, from the three that the third pilot left; 269 sats for 269 vB | [`5c33d5fc…`](https://mempool.space/signet/tx/5c33d5fcbfe691ea01da05ca2ad1b952c9d6668a3a5793bea66259667f16d060) | 336,244 |
| Funding: the depositor's program pays an 800-sat vault; 183 sats for 111 vB | [`cb14c638…`](https://mempool.space/signet/tx/cb14c638682e492c90942ab9db5f35164f339ecd012f253f10e1bb7ce418a329) | 336,245 |
| PTLC lock, for twelve hours | `be5969f7…` | Momentum 82 |
| Both signatures, once 31 Momentums confirmed the lock. The counterparty's program is killed and started again. | | Momentum 113 |
| Payout parent: version 3, no fee, 124 vB, sent once the funding had two confirmations | [`986f2bc1…`](https://mempool.space/signet/tx/986f2bc1afaa5cebb62f8cefd88dfc8194f53209051b3a3bd5b833419caded30) | 336,247 |
| Its P2A child: 139 sats for 153 vB | [`6052c03c…`](https://mempool.space/signet/tx/6052c03c6b960980790141df646fe201c464e59f59e07bcb4867f851050bfc55) | 336,247 |
| Zenon unlock with the scalar from the payout in the mempool. The depositor's program is killed and started again. | `6d00a697…` | Momentum 195, 42,050 s before the lock's expiry |
| What was left, back to the pilot's address; 169 sats for 169 vB | [`803ce66b…`](https://mempool.space/signet/tx/803ce66bd043f85828c2d105a17dbf18957826f7f21b037c8e372f7f29ce917f) | 336,248 |

**The mempool was enough.** The depositor's program found the payout in its own
node's mempool and opened the lock 35 seconds after the counterparty had sent
the package. A block held the payout six minutes later.

**Both restarts kept the swap going.** The counterparty's program was killed
when it held the finished payout and had not sent it. Its next run read the
payout from its private directory, waited for the funding's second
confirmation, and sent it. The depositor's program was killed when the Zenon
chain already held its unlock and the program did not know. Its next run got
the same unlock from its wallet and waited until 31 Momentums confirmed it.

The counterparty ended with 661 sats more, the vault's 800 less the fee, and the
depositor with the ZNN. The blocks from 336,245 to 336,247 came 583, 1,125 and
447 seconds after the previous one. The test took 2,347 seconds, and fees came
to 760 sats.

## Fifth pilot

The fifth run was a swap that ends without a payout. The counterparty's program
was killed when both had signed, just before it would have sent the payout, and
it came back only after the depositor had its BTC again. Each party used the
[wallet program](architecture-decisions.md#lane-a-zenon-wallet) and a Zenon node
of its own.

| Step | Transaction or call | Block |
| --- | --- | --- |
| A coin for each party, 738 and 777 sats, from the one that the fourth pilot left; 77 sats for 154 vB | [`32789166…`](https://mempool.space/signet/tx/3278916659f1e68060903c040b6cae975a8865d751bfa2fa71f821a9756c0b39) | 336,256 |
| Funding: the depositor's program pays a 680-sat vault; 58 sats for 111 vB | [`3cde95d6…`](https://mempool.space/signet/tx/3cde95d6e4899895deb4e5f954495b3439d3929cc8f467dda3d849a807058b2e) | 336,257 |
| PTLC lock, for twelve hours | `7f5ee4c4…` | |
| Both signatures, once 31 Momentums confirmed the lock. The counterparty's program is killed. | | |
| CSV refund: version 3, 65 sats for 129 vB, sent at tip 336,262 | [`e73f1471…`](https://mempool.space/signet/tx/e73f147164914ea75c88569529087a4f30e0649d9ca112067962a7208e25fc61) | 336,263, its maturity height, 39,909 s before the lock's expiry |
| The counterparty's program starts again and waits for the refund's second confirmation. | | 336,264 |
| Zenon reclaim | `92bb34f8…` | after the network skipped to the expiry |
| What was left, back to the pilot's address: 503 and 665 sats; 112 sats for 111 vB each | [`dd461c3c…`](https://mempool.space/signet/tx/dd461c3c64912d6437fe810929527854037ac8e302517443685649832ff89745), [`eefde126…`](https://mempool.space/signet/tx/eefde126e06438cea74292c170dcaf2105e5c2de24f24d4fa0fe1a9bbbd79b3e) | 336,266 |

**The refund took the first block that could hold it.** The depositor's program
sent it 12 seconds after a node had seen block 336,262, and the next block
confirmed it.

**The finished payout stayed unused.** The counterparty's program found it in its
private directory after the restart, but the refund had taken the vault. It
waited for the refund's second confirmation, since after a reorganization of one
block the payout could still have won, and then for the lock to expire.

The depositor ended with 123 sats less, the fees of its funding and its refund,
and the counterparty with all that it had. The blocks from 336,257 to 336,263
came 88, 89, 1,495, 396, 447, 819 and 94 seconds after the previous one. The
test took 4,487 seconds, and fees came to 424 sats.

## Sixth pilot

The sixth run repeated the fourth's scenario, a swap with a payout in which both
programs were killed. Three things had changed since. The payout has
[no anchor](architecture-decisions.md#lane-a-disclosure) any more, so the fee
child spends the counterparty's own output. Each party made or opened the lock
with its own Zenon wallet, on a Zenon node of its own. And a party's Bitcoin
node was killed together with its program.

| Step | Transaction or call | Block |
| --- | --- | --- |
| A coin of 728 sats for the depositor, from the two that the fifth pilot left, and 334 sats back; 106 sats for 212 vB | [`6cfcd587…`](https://mempool.space/signet/tx/6cfcd5875356f3df2478a46625a8efbfc1640ae96dc5b37580a499bd0f2333a8) | 336,277 |
| Funding: the depositor's program pays a 670-sat vault; 58 sats for 111 vB | [`d999f068…`](https://mempool.space/signet/tx/d999f068958060111780dd0f2df65dc86d97026b2fcafb33a3d7d9c4fda6eaa6) | 336,278 |
| PTLC lock, for twelve hours | `f6bd03c1…` | |
| Both signatures, once 31 Momentums confirmed the lock. The counterparty's program and node are killed and started again. | | |
| Payout parent: version 3, no fee, 111 vB, sent once the funding had two confirmations | [`d78056ac…`](https://mempool.space/signet/tx/d78056ac65a779784c6b6e11e21802819851d600b4bba9c98c2f5701f6d7ff65) | 336,280 |
| Its child, which spends the counterparty's output: 56 sats for 111 vB | [`9471b866…`](https://mempool.space/signet/tx/9471b866e12ea6e8cda8b9b9e4c699781d81337494875f7c7591a96c90bc33dd) | 336,280 |
| Zenon unlock with the scalar from the payout in the mempool. The depositor's program and node are killed and started again. | `ba95e4f8…` | more than eleven hours before the lock's expiry |
| What was left, back to the pilot's address, 502 sats; 112 sats for 111 vB | [`bca3ff80…`](https://mempool.space/signet/tx/bca3ff808fdd80356a49dcc20a48d852d3a726af6c555a939c19260fb026de8f) | 336,282 |

**The network relayed the new payout.** Within 38 seconds the depositor's node
had the package from a public peer, and the depositor's wallet had opened the
lock with it. A block held the payout 17 minutes later.

**A lost mempool cost time and no coins.** The depositor's node came back
without the payout, so the program had nothing to read the scalar from until
block 336,280 brought it. By then the Zenon chain had held the unlock for 17
minutes, and the wallet named it again.

**Full blocks took nothing cheap.** Signet made no block for half an hour while
the first payment waited, at 0.5 sat/vB. The block that came then held nothing
below 1 sat/vB, and the next one took the payment two minutes later, along with
others of 0.1. Of the seven fullest blocks from 336,251 to 336,283, six held
nothing below 1 sat/vB, while 25 of the 26 lighter ones did. A payout that such
a block leaves out
[doubles its fee](architecture-decisions.md#lane-a-operators).

The counterparty ended with 614 sats more, the vault's 670 less the fee, and the
depositor with the ZNN. The blocks from 336,276 to 336,280 came 1,800, 133, 60,
1,307 and 1,094 seconds after the previous one. The test took 4,589 seconds, and
fees came to 332 sats.

## Seventh pilot

In the seventh run each operator had a machine of its own and followed the
[guide](lane-a-two-machines.md), whose commands and files the run took from the
text. Two of GitHub's runners reached each other over a WireGuard tunnel between
their public addresses. Each built the programs, made its own keys and ran its
own Signet node and its own `znnd`, go-zenon-v1's daemon. Before that they
exchanged certificates and Zenon addresses as artifacts of the run. Once a party
had signed, its program and both of its nodes were ended without notice. The
counterparty's machine came back after 30 seconds and the depositor's after 90.

| Step | Transaction or call | Block |
| --- | --- | --- |
| A coin of 728 sats for the depositor, from the two that were left; 108 sats for 169 vB | [`8df42b4a…`](https://mempool.space/signet/tx/8df42b4ab7b1b7d0167ae97c6a8cf8fc786af3f1a85627a848162475f98b1970) | 336,291 |
| Funding: the depositor's program pays a 670-sat vault; 58 sats for 111 vB | [`846c1d50…`](https://mempool.space/signet/tx/846c1d50bb52c2cca740632ac817070eb702e0b70897099428d0b58fd9988284) | 336,292 |
| PTLC lock of one ZNN, for twelve hours | `ea5530f0…` | |
| Both signatures, once 31 Momentums confirmed the lock. Both machines go down and come back. | | |
| Payout parent: version 3, no fee, 111 vB, sent before and after that | [`527d96d7…`](https://mempool.space/signet/tx/527d96d7b65859c1b2eef71e97336b448d25bca8bebb79992f02342549c8751e) | 336,295 |
| Its child, with twice the first fee: 112 sats for 111 vB | [`d72026d0…`](https://mempool.space/signet/tx/d72026d0a10e67f373f8f72e1e82058b0152b2e0e81f14719ee26e36d208a8e4) | 336,295 |
| Zenon unlock with the scalar from the payout in the block | `6fba7046…` | more than eleven hours before the lock's expiry |
| What was left, back to the pilot's address, 446 sats; 112 sats for 111 vB | [`12e429f7…`](https://mempool.space/signet/tx/12e429f7d9be1c5d99ce7b13728a3980ac98d495dc316770f8cd337bd1efa932) | 336,296 |

**Both machines were down at once.** The depositor's stopped a second after its
party had signed, and the counterparty's four seconds later, in the same second
in which it had sent the payout. Each program went on from its own files.

**A block that came meanwhile doubled the fee.** Block 336,294 followed 18
seconds after the payout and did not hold it. Whether the network had ever heard
of the payout, the restarted program could not know. It counted the block and
doubled the fee, from 56 to 112 sats, which the counterparty paid out of the
vault.

**The depositor needed the block.** The second package went out while its
machine was still down. Its node did not hear of the package later, so its
program found the scalar 16 minutes later in block 336,295, and opened the lock
then.

The counterparty ended with 558 sats more, the vault's 670 less the fee, and the
depositor with the ZNN. The blocks from 336,291 to 336,295 came 952, 594, 192,
163 and 994 seconds after the previous one. The swap took 53 minutes, and fees
came to 390 sats.

## Limits

- **Isolated Zenon leg.** One producer made all Momentums, and since the fifth
  run each party had a node beside it. In the seventh these were go-zenon-v1's
  own daemon on two machines, and before that nodes of one Go test. After each
  Bitcoin refund confirmed, the test skipped ahead to the lock's expiry for the
  reclaim. A swap on Zenon's public testnet has to wait for the PTLC contract
  there.
- **Easy Signet conditions.** The vaults held 3,000 sats or less, and
  Signet's mempool was nearly empty. The fee bump replaced a child that would
  have confirmed anyway, so the runs met no fee competition, unlike
  [a swap on regtest](architecture-decisions.md#lane-a-operators), and they met
  no reorganization. Signet's blocks come from a central signer, whose mempool
  decides inclusion.
- **One operator.** The first six runs had one machine for both parties. In the
  first the depositor reached the counterparty over plain loopback TCP. In the
  second it used mutual TLS across a network namespace, and from the third on
  the counterparty was also another user. In the seventh each party had a
  machine of its own, but one workflow started both. No two people have run a
  swap yet.

Three limits held only for the earlier runs:
- The first three revealed the secret at the funding's first confirmation. Since
  then the counterparty waits for the second.
- The payouts of the first four had an anchor that anyone may spend. A hostile
  depositor could have put its own child in the place of the counterparty's and
  then withdrawn it, and no run would have sent the first child again. None met
  such a child. The payout has since
  [lost that output](architecture-decisions.md#lane-a-disclosure).
- In the first three a single program played both parties, and in the fourth the
  Go test still answered for their Zenon wallets.

## Next run

```sh
gh workflow run lane-a-two-machines.yml -R edgepillar/zenon-btc-vault --ref main -f network=signet
```

This gives each party a machine of its own, as in the seventh pilot. Some of
GitHub's runners sit behind a NAT that lets no other machine in. A run that gets
one ends in its first minute and has to be started again.

[Another workflow](../.github/workflows/lane-a-signet.yml) runs the swaps on one
machine. Its mode `payout` is a swap without a crash. `restarts`, `refund` and
`lost_lock` kill a program on the way, and `check` starts the nodes and spends
nothing. In `payout` and `restarts` the Zenon side is a
[private network](../tests/lane_a_zenon_daemons.py) of go-zenon-v1's own daemon.
The other two stay with the Go test, since only that can skip the twelve hours
until a lock expires.

The vault holds 5,000 sats, and the agreed feerate is 0.25 sat/vB. A swap needs
about 5,200 sats at the pilot's address, and most of them come back. The seventh
pilot left 446, so the next run first needs a new coin there. The vaults of the
last two pilots held 670 sats. The depositor has a
[stricter rule](architecture-decisions.md#lane-a-operators) for the fee since
then, and for so small a vault it would sign only at 0.15 sat/vB or less.
The [regtest](../tests/regtest_lane_a_operators.py) runs the same swaps with the
same amounts on each pull request that touches them.
