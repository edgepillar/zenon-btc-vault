# Devnet runs of the SPV-checked vault

Each run of the flow that [`registrar-spv.md`](registrar-spv.md#devnet-run)
describes and whose steps it numbers. Since 23 December 2026 the flow has a
[workflow](../../.github/workflows/spv-devnet.yml) of its own and runs on the
Zeno sources that [`upstream.sh`](upstream.sh) pins. Before, a mode of the
[release workflow](../../.github/workflows/zeno-release-e2e.yml) ran it on an
older devnet. The design note keeps the latest run's gas for each call. The
[evidence archive](../../docs/evidence-history.md#permanent-evidence-archive)
keeps the cited runs' logs and receipts.

## The vault on a light client

[`light-devnet.ts`](light-devnet.ts) runs the
[vault that holds a light client](contract-light-client/README.md) on the same
devnet, with a [workflow](../../.github/workflows/light-devnet.yml) of its own.

The latest run, at `e8c188f`, passed on 2 January 2027 in 105 minutes once the
devnet was up. Two wallets of Bitcoin Core 32.1, the depositor's and an
operator's,
[share the release's key](contract-light-client/README.md#sharing-the-releases-key)
of each deposit. The relayer is a service of systemd with a user of its own,
[installed](../../tests/install_light_relayer.py) with the
[commands on the vault's page](contract-light-client/README.md#as-a-service).
The depositor's programs and the signer's are processes of their own. They all
read the module's rules from the file that its build writes, and reach the Zenon
node by WebSocket, as the page configures them, through a [link](light-link.ts)
that can break the connection.

1. A new account got 20 ZNN and 60 payments too small to be worth a block.
   [`vault-receive.ts`](vault-receive.ts) took the first and left the others. No
   QSR was fused for the account yet, so it did proof of work for that.
   [`light-deploy.ts`](light-deploy.ts) deployed the module from that account
   with half of the storage that the run needs. The flow killed the program as
   soon as its deployment was out, and again after its purchase. Started a third
   time it found both and sent nothing. Another account bought the other half.
   The relayer, [`light-relayer-service.ts`](light-relayer-service.ts), told its
   operator that no QSR was fused for its account. It put the client into the
   contract with a call that took 171 seconds of proof of work, and by then
   somebody had fused some. It brought the client to block 102. The first of its
   two Bitcoin nodes did not answer, so it followed the second one and told its
   operator. Then it made room for blocks to come with six calls of `fill`.
   [`light-status.ts`](light-status.ts) looked from outside and found nothing
   wrong. It also said that a batch pays out 1,000 ZNN at most, and no QSR yet.
2. [`light-deposit.ts`](light-deposit.ts) said what to pay for a deposit of 7
   ZNN, and the depositor's wallet paid 0.0125 BTC in block 103. As soon as the
   node had taken the relayer's call with that block, the connection broke
   before the answer, and nobody reached the node for 20 seconds. The relayer
   waited for the node and asked it for the call. The node had it, so the
   relayer did not send it again, and its operator heard nothing of it. Once the
   client had settled that block, the program registered the deposit with a fee
   of 1 ZNN and 728,975 gas. Another account could not use the payment (code 8),
   and the depositor could not use it twice (code 10). Another account's `relay`
   of a block that the client had already counted as a `tick`. The depositor
   took the one authorization, and a second one failed (code 13).
3. No payout came, so the depositor's wallet took the bitcoin back in block 109,
   the first that the CSV delay of six blocks allows.
4. The relayer lost its Zenon node and told its operator so. Then the flow
   killed it, and the node came back. Core mined a heavier branch that confirmed
   the same refund in block 110, under a coinbase of 12,000 bytes, and led at
   block 121, and Settlement's administrator paused the domain. The relayer
   started again and told its operator that the node was back, which only it
   could know from what the killed one had written down. It told of the pause
   too, and kept its answer back for three rounds. `light-status.ts` named the
   pause, the branch and the 13 blocks that the client lacked, and ended with an
   error. Once the pause was over, the relayer sent the answer in two pieces.
   Then the administrator announced another runtime for the domain. The relayer
   told its operator from which Momentum on that can come, and `light-status.ts`
   named it.
5. The refund's old proof failed (code 1), and the new one did too, since the
   vault did not have that coinbase (code 14). Once the branch had led for the
   contract's delay, [`light-refund.ts`](light-refund.ts) sent the coinbase in
   two pieces, with 1,175,707 and 834,393 gas, and got the 7 ZNN back with
   716,300. By then the administrator had paused what Settlement pays out.
   [`vault-withdraw.ts`](vault-withdraw.ts) said until when, `light-status.ts`
   named it, and the program for a deposit handed nothing over. The flow stopped
   the domain's executor and lifted the pause. So nobody but the depositor was
   left to relay the refund and to release it, and `vault-withdraw.ts` did both.
   The depositor took it with `vault-receive.ts`, along with the 8 ZNN of a call
   that the vault had refused. Then the executor came back. A second refund
   failed (code 13). Then the relayer lost its node again, and the flow killed
   it. This time systemd started it after 30 seconds, while the node was still
   down. It told its operator so, waited, and went on once the node was back.
   The depositor's program asked for no bitcoin before the announced change.
   Told its hash, it did. The change went into force, the relayer told its
   operator so, and all that follows ran on the new runtime.
6. The depositor paid for another deposit of 7 ZNN in block 122. The next one
   was to be in QSR, and the program refused it: Settlement takes no QSR on a
   domain until its administrator has set how much of it a batch may pay out.
   The administrator announced that bound, set it with the same call after the
   devnet's delay of six Momentums, and sent the depositor 60 QSR, which
   `vault-receive.ts` took. Then the depositor paid for a deposit of 50 QSR in
   block 124, with a fee of 10 QSR. When the program had just sent its call for
   the deposit in ZNN, the domain's executor and its gateway stopped, and the
   flow killed the program. Settlement took the call all the same. The relayer
   told its operator that the gateway's port refused connections. The gateway
   came back before the executor, and showed a state without the call. The
   program, started again, said that the account's last call was missing there,
   and so did the one for the other deposit. Once the executor was back, one
   found its deposit registered. The other registered the QSR, and the
   connection broke once more, right after the node had taken that call. The
   program found it at the node 20 seconds later, waited for its receipt and
   took the authorization. The account made three calls for both deposits and
   the authorization, and none of them twice.
7. [`light-release.ts`](light-release.ts) watched the deposit in QSR without a
   key of its own. It waited until Settlement had finalized the deposit and the
   authorization. By then the authorization lay deeper than the twelve Momentums
   that the flow asks for, so the payout could go out. Both wallets signed it,
   each of them twice. It pays no fee itself, so a second transaction paid 1,385
   sats for both. Core took them in block 126, and a refund could not have come
   before block 130. A last look from outside found nothing wrong.
8. The operator started an executor of its own, which settled nothing, and the
   relayer's next process looked at that one as well. Then the domain's executor
   and its gateway stopped. The relayer said that the gateway showed no state,
   handed over four new blocks, and saw in its own executor that the client had
   them. Once both were back, the operator's own executor stopped. The relayer
   said that too, and went by what Settlement held. The depositor's program,
   with the same executor in its configuration, found its deposit both times.
9. At last the account that holds the devnet's sporks activated one that no
   version of the node knows. The nodes stood right below it and still answered,
   and no Momentum came any more. `light-status.ts`, with a clock that ran
   eleven minutes ahead, named the spork and asked for a newer version of the
   node.

Four of the programs first got a clock that ran eleven minutes ahead:
`vault-receive.ts`, `light-deploy.ts`, `light-status.ts` and `light-deposit.ts`.
To them the node looked like one that has lost its network or still catches up
with it. Each said so and stopped before it did anything.

The relayer has the receipts of 79 calls, all of them successful, with
52,252,063 gas and 1,081,964 for the dearest, of the 2 million that the flow
gives each call. Its alerts went to a webhook, and it raised no others than
those of its plasma, of the first Bitcoin node, which every start repeats, of
its Zenon node, of the pause, of the announced change, of the gateway and of its
own executor. It gave 87 signs of life to a monitor.
[`light-devnet-receipt.json`](light-devnet-receipt.json) has every call with a
receipt.
[Devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53313880856/job/165106959717)

It came to that in steps, and each of these runs passed. The minutes count once
the devnet is up:

| Run | December | Minutes | What was new |
| --- | --- | ---: | --- |
| [`8448471`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51673915257/job/159732744237) | 24 | 56 | The first one, which the tag `light-vault-devnet-2026-12-24` keeps. The relayer's service, a heavier branch and a refund that the flow proves itself. The module has 46,746 bytes and code hash `3d5ba672…` |
| [`dc0c3dd`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51699930968/job/159818636319) | 25 | 55 | The depositor's own programs, and a module that takes a long coinbase in pieces, with 50,638 bytes and code hash `7b2bab8f…` |
| [`4403570`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51718895659/job/159880517572) | 25 | 58 | A module of 50,646 bytes with code hash `089a53be…`, in which a `relay` of known blocks is a `tick` |
| [`ab7bcc4`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51741091262/job/159951939382) | 25 | 58 | A second Bitcoin node for the relayer, and a first one that does not answer |
| [`e13d931`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51756228323/job/160000528161) | 25 | 58 | The pause of Settlement and the alert `paused` |
| [`b75dd24`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51820121090/job/160204883026) | 25 | 77 | A second deposit that is paid out, and `light-release.ts` |
| [`784795a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51832919399/job/160245700053) | 25 | 77 | The depositor's program takes the authorization |
| [`da4022b`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51850745222/job/160302784084) | 25 | 77 | `light-status.ts` |
| [`dc1ea29`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51880554014/job/160398655413) | 26 | 77 | Two wallets of Bitcoin Core for the second deposit. Until then the flow signed the payout itself, and until `49fd4b2` the first deposit's refund |
| [`49fd4b2`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51892398331/job/160436639024) | 26 | 84 | The depositor's wallet pays for the first deposit and takes it back |
| [`4a073f8`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51923390888) | 26 | 82 | Both payments with `light_wallet.py pay`, which keeps their order when the fee is raised |
| [`0ef0a64`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51933076536/job/160566315807) | 26 | 83 | A module of 53,599 bytes with code hash `371f5f89…`: room for the blocks to come, a fee, and the deposit and the bitcoin as two amounts |
| [`c49fdd3`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52001152710/job/160781466150) | 26 | 85 | A module of 55,342 bytes with code hash `1892987a…`, whose calls [cost less to prove](light-vault-design.md#what-proving-a-call-costs) |
| [`656484c`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52035150830/job/160890693195) | 27 | 85 | Two deposits at once, and an executor and a gateway that stop while the call for one of them is on its way |
| [`700827d`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52063304908/job/160981102863) | 27 | 86 | A module of 54,526 bytes with code hash `21ca8117…`, whose client [catches up from far behind](light-vault-design.md#the-light-client) |
| [`962692a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52068639341/job/160998079200) | 27 | 85 | The depositor's program looks at the account, the storage quota, Settlement and the most that a batch pays out before it asks for bitcoin |
| [`6d54ef7`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52111999620/job/161136964057) | 27 | 87 | The release's program and the wallets ask whether the node has seen a block lately. This chain's blocks have times of 2011, so the flow allows a century |
| [`b5595e1`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52146255225/job/161246482378) | 27 | 85 | The programs reach the node by WebSocket, and lose the connection twice right after a call. Until then they used HTTP |
| [`67027a6`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52159324279/job/161288296596) | 27 | 85 | The programs find a call again whose answer a broken connection kept back. The relayer had sent its one a second time until then |
| [`c03d0c0`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52161338223/job/161294747286) | 27 | 85 | The relayer as a service of systemd, which starts it again once it is killed. Until then it was a process of the flow |
| [`a1a765d`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52162365866/job/161298053829) | 27 | 86 | `light-deploy.ts` deploys the module and buys its storage. Until then the flow did both with the devnet's own code |
| [`9d22833`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52177276365/job/161346199750) | 27 | 87 | A new account deploys the vault, with ZNN that it has to receive first. The account of the runs before had its ZNN from the start |
| [`06b20ef`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52179703424/job/161353966019) | 27 | 86 | The program that deploys is killed after each of its sends, and makes neither of them twice |
| [`10ec73c`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52225945676/job/161502468924) | 28 | 88 | Four programs see a node that lags, and stop |
| [`e16acd9`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52241005327/job/161550230941) | 28 | 84 | Today's module of 54,523 bytes with code hash `f2b1c234…`. Its code is that of `700827d`, but [every machine](contract-light-client/README.md#building-the-module) builds the same bytes |
| [`6ce0ca2`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52258925319/job/161607743418) | 28 | 88 | The programs read the module's rules from its build. Until then the flow told each of them the numbers |
| [`5b8a9e0`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52314470660/job/161793055644) | 28 | 85 | The relayer loses its Zenon node before it is killed, and starts while the node is down. Until then it ended when it started without its nodes, and forgot what it had told its operator |
| [`3abcc0c`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52334958139/job/161863296859) | 28 | 85 | The alert names the Zenon node. In the run before one said only "socket not ready" |
| [`9648810`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52365994087/job/161969692361) | 28 | 87 | The programs renew their client of the gateway after an hour, since `zeno-client` keeps the roots of every batch as long as it lives |
| [`1526566`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52368482979/job/161978241374) | 28 | 87 | The alert names the gateway |
| [`ed24ac9`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52412154438/job/162127156122) | 29 | 90 | The programs say when another program of their account has taken a block's place |
| [`e4a4749`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52415275252/job/162137129955) | 29 | 89 | The domain gets another runtime, which its administrator announces before. The change came about a minute before it would have lapsed |
| [`c61f2c6`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52432035745/job/162193724110) | 29 | 91 | The depositor brings the refund to Zenon with `vault-withdraw.ts` while no executor runs. Until then the flow did that with the devnet's own code, unless an executor came first |
| [`e09d5ef`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52434864473/job/162203301880) | 29 | 91 | A program asks the node for its sporks once the newest Momentum is old |
| [`71531a4`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52449198176/job/162250869292) | 29 | 92 | An alert says when it is the gateway that lags behind Settlement. This branch did not have the next row's change yet |
| [`70ec650`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52446164051/job/162240797033) | 29 | 92 | The network goes on with a spork that no node knows |
| [`f17982a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52463720304/job/162298536614) | 29 | 94 | The relayer says when too little QSR is fused for its account |
| [`737a661`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52465119717/job/162303132984) | 29 | 97 | The operator runs an executor of its own, and the relayer goes by the newer of two states. Until then it would have read that executor alone |
| [`6f75d23`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52481322947/job/162356348998) | 29 | 99 | The relayer starts with 60 fused QSR. In the two runs before it had 40, which [do not pay for its longest call](contract-light-client/README.md#running-a-relayer) |
| [`c7b45ea`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52501620077/job/162424705173) | 29 | 98 | Two accounts begin without fused QSR and do proof of work |
| [`eb637f3`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52581913264/job/162700743786) | 29 | 97 | The depositor's program goes by the newer of two states as well |
| [`43b9ae2`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52624780102/job/162848008747) | 30 | 99 | A read of a gateway that lags is tried for 18 seconds, where it had been 48. The [run before it](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52604967669/job/162780224561) at `98e142d` passed too, but the release's program failed 13 rounds, since a finalized batch needs the longer time |
| [`f6b89b6`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52725213598/job/163180697108) | 30 | 99 | The deposit that is paid out is in QSR, which Settlement takes only once its administrator has set a bound. Three runs before it passed with nothing new in the flow: at [`6267e7f`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52660672049), [`f845170`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52678814032) and [`5e0389e`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52703639166/job/163108779088) |
| [`7ab8a6f`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52735591561/job/163215778916) | 30 | 102 | The refund's block has a long coinbase, and the depositor's program sends it in two pieces. Until then the flow also saw a refund fail that came too early (code 7) |
| [`a8a8240`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52744001930/job/163244044860) | 30 | 103 | `light-status.ts` shows how much of each coin a batch may pay out |
| [`2161f44`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52787613692/job/163392286651) | 30 | 103 | Nothing in the flow. The programs miss no payment while the queue moves, take whichever version of a block comes first, and send the chunks that Settlement lacks. Two runs before it passed with some of that: at [`558f7e8`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52773014117/job/163342355701) and [`33cdcc4`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52775076056/job/163349420066) |
| [`d80e896`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52825092033/job/163520321950) | 30 | 104 | Nothing in the flow. The storage quota is read from the same batch as everything else, and the depositor's wallet pays again only six blocks after a payment has lost its coins. One run before it passed with that, at [`2b51232`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52820834643/job/163505895819) |
| [`43c54d7`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52915940844/job/163824359908) | 31 | 106 | Nothing in the flow. A program makes its next call only once the last one lies six Momentums deep, and right after the account's last block. A block whose Momentum a longer chain has replaced goes out again. The payout also needs an authorization that lies twelve Momentums deep, where the program asks for an hour by default. Three runs before it passed with some of that: at [`67691eb`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52882182634/job/163713357017), [`123648d`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52901420637/job/163776877142) and [`c0ed2a2`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52906974715/job/163795019071) |
| [`781603f`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52975879011/job/164022903644) | 31 | 105 | Nothing in the flow. `light-deploy.ts` names the contract only once Settlement's receive of the deployment lies six Momentums deep, and reads the quota again before it buys. The run before it, at [`4832687`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52964140570/job/163983980754), passed too. Since that one the programs find their account's last call behind any number of payments, and the wallet its deposit in any output |
| [`68cf3f4`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53004174267/job/164117618462) | 31 | 106 | Nothing in the flow. The programs say why a Bitcoin node turned them away |
| [`a3b90b6`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53078626462/job/164362814376) | 1 January | 112 | Nothing in the flow. A new key is on the disk before its address is shown, and an account without QSR does its proof of work again if the price has risen meanwhile |
| [`79e3e16`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53108264313/job/164456221721) | 1 January | 107 | Nothing in the flow. The publisher asks for the price of plasma again if it has risen before the node has a block |
| [`2964961`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53217278859/job/164799492188) | 2 January | 101 | Nothing in the flow. The program that takes payments first settles a block that an earlier run left behind. A relayer whose budget is spent goes on with its answer to a branch until the vault shows the node's chain |
| [`cb5c273`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53248426323/job/164899853665) | 2 January | 111 | Nothing in the flow. The relayer remembers the last block of each of its last twelve pieces, in case another branch drops the newest ones, and sends no piece with blocks of two branches. A release waits if the node has seen another block by the end of its look |
| [`e8c188f`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53313880856/job/165106959717) | 2 January | 105 | Nothing in the flow. The depositor's two programs end only once Settlement took the batch with their last call six Momentums ago. The program that deploys takes a refusal as final only then too |

From `4403570` to `4a073f8` the depositor's calls took the same gas in every
run, but for three units in a registration. In the latest run the authorization
took 457,236, exactly what the contract's tests measure for it.

Eleven attempts failed. The first stopped at the flow's type check. In the
second the flow decided for the relayer itself and sent an input every few
Momentums, while the devnet settled about a batch a minute. Its backlog grew,
and a register waited longer for its batch than the flow allowed. The relayer
now sends an input only when the client's clock would stand, and the flow waits
longer for a batch. Two failed before the run at `dc0c3dd`. In one the
depositor's programs did their work, but the flow then followed the refund's
receipt with a tool that has to see it from the start. In the other the devnet's
own start stood still. The fifth, before the run at `da4022b`, stopped at the
first look from outside. The program's answer had a field with the name by which
the decisions ask for a value. The sixth never had a devnet: GitHub answered 503
for a file of one of its images. The flow now starts it a second time then. Two
failed before the run at `656484c`, one at the type check. In the other the
depositor's wallet took the output of the deposit that was open for the payment
of the next one, and could not sign that.
[`light_wallet.py`](../../vault_evidence/light_wallet.py) now locks such outputs
in the wallet. The ninth, before the run at `b5595e1`, broke the connection
[too early](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52134146901),
at the question before a call. So the program registered the deposit after that,
as it should, and the flow had expected no second try. The tenth, at `5e0389e`,
[ended](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52702005885)
after seven minutes: a connection of GitHub's machine held a port that the
devnet needs. Each job now reserves these ports at its start. In the eleventh,
at `b582e30`, the flow
[asked](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52710966917)
for the QSR before a Momentum held the payment.

### On the public Signet

[`light-signet.ts`](light-signet.ts) runs the same vault on the devnet, while
its client follows the public Signet through two Bitcoin nodes. The module has
[short rules](contract-light-client/src/signet.rs) for that, and the relayer the
configuration that the contract's page shows for mainnet.

The first run, at `02e614e`, passed on 25 December 2026. It pinned block 336,713
as the root, twelve below the tip, and built the module with it. The relayer put
the client into the contract, and two minutes later it was level with the
network. The depositor's program said what to pay, and the coins of the
[Lane A pilots](../../docs/lane-a-signet-pilot.md) paid
[422 sats](https://mempool.space/signet/tx/366be30105b7efa959669bee08a774ca9637444571fd7010fbd8834181b6a051)
into the vault's output. Signet confirmed that in block 336,732 some 40 minutes
later. Once the client had held the block two deep for 30 Momentums, the program
registered the deposit with 1,048,660 gas. The depositor authorized a payout,
but none came. In block 336,738, the first that the CSV delay of six blocks
allows, the refund key took
[the bitcoin back](https://mempool.space/signet/tx/2bfaf2ee59f74e467403e27893453ed7c2ff3fd427028bb72701c5aa1c3225f9).
That block had to be four deep for 60 Momentums. Then the depositor's other
program got the deposit back with 966,983 gas, and it was received on L1.

While the run went on 13 blocks came. In the median Settlement held one in the
client nine minutes after the node had it, and 15 minutes at most: the relayer
lets blocks wait for each other until the client's clock would stand. It made 13
calls with 9,476,494 gas and raised no alert.
[`light-signet-receipt.json`](light-signet-receipt.json) has every call. An
attempt before this one looked for the module in the wrong directory and stopped
before it paid anything.
[Run on Signet](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51816666212/job/160193861874)

The second run, at `c6a3b97`, passed on the same day and ended with a payout.
Its module leaves twelve blocks before a refund, and block 336,732 was its root.
[The payment](https://mempool.space/signet/tx/d7a2186e4132dd2a8fa0f10b3de6afa37b2b1aa4a9eee5fdfceecd2aca54ef0a)
of 378 sats lay in block 336,750, so a refund could come from block 336,762 on.
The vault took the deposit once the client had held that block for long enough,
and the depositor authorized the payout. [`light-release.ts`](light-release.ts)
waited until Settlement had finalized both. With the node at block 336,753 it
said that the payout fitted the next eight blocks alone. The cooperative key
signed, and Signet confirmed
[the payout](https://mempool.space/signet/tx/bded7101fb6eb225eacdc32b2df624e3235cd560be55658109b5cad4693e1f52)
in block 336,755. The relayer made seven calls with 5,563,675 gas and raised no
alert.
[`light-signet-payout-receipt.json`](light-signet-payout-receipt.json) has every
call.
[Run on Signet](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51832268066/job/160243598374)

Both runs show that the programs work with blocks that come when they come. They
say nothing about the price of an attack, since Signet's blocks take so little
work that anybody can forge them.

### On mainnet's own blocks

[`light-mainnet.ts`](light-mainnet.ts) rehearses a deployment. The vault runs on
the devnet with [mainnet's rules](contract-light-client/src/mainnet.rs), and its
client follows mainnet while the blocks come. The relayer and the look from
outside have the configurations that the contract's page shows. Their
[two Bitcoin nodes](../../tests/header_node.py) know headers alone, which they
ask of public nodes and check for their work. Nobody pays anything, so there is
no deposit.

The latest run, at `9e9941c`, passed on 1 January 2027 in 147 minutes once the
devnet was up. It took block 982,006 as the root and built the module with the
[commands on the vault's page](contract-light-client/README.md#building-the-module),
in a folder that the system owns. Then it built it again from the root's height
alone, with its other node, and got the same bytes.
[`light-deploy.ts`](light-deploy.ts) deployed these 54,576 bytes with code hash
`e8818dde…`, and bought the storage in two steps. The relayer was a
[service of systemd](contract-light-client/README.md#as-a-service), with the
rules that the build wrote. The client then lay 593 blocks behind mainnet,
almost four days. The relayer handed eight blocks to a call and had the client
level after 35 minutes and 77 calls with 73.4 million gas, of the billion that
its budget allows a day. Then it made the room for blocks to come. After 80
minutes in all, 205 calls and 145 million gas the vault had room for 2,500
blocks and would have taken a deposit. The relayer went on to 3,100, so that it
need not call for every block, which made 159 calls of `fill` with 89.2 million
gas.

From then on five more blocks came in an hour. The relayer handed four of them
over in one call of 0.75 million gas, and the last one still waited for others.
In the median Settlement held a block in the client 5 minutes after the node had
it, and 10 minutes at most. The dearest of all 239 calls took 972,848 gas of the
2 million that an input may use.

Somebody outside looked five times, a quarter of an hour apart, and found
nothing wrong. The relayer ran for more than two hours, renewed its client of
the gateway meanwhile, and raised no alert. The root itself did not move, since
a block has to lie 576 deep for six hours before it can. A
[test](../../tests/light_vault_history.py) plays the rest with ten weeks of
blocks. [`light-mainnet-receipt.json`](light-mainnet-receipt.json) has every
call.
[Rehearsal](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53113152794/job/164471377265)

The run at `de282bf` passed on 31 December 2026 in 147 minutes, with block
981,919 as its root. Its client was level after 35 minutes, and the vault ready
for a deposit after 80. Eight blocks came in the hour after that, and Settlement
held them 13 minutes after the node in the median and 26 at most.
[At `de282bf`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/53034512015/job/164218757838)

The run at `e6ac10a` passed on the same day in 148 minutes, with block 981,830
as its root. Its client was level after 36 minutes, and the vault ready for a
deposit after 80. Of the seventeen blocks in the hour after that, Settlement
held all but the last, 6 minutes after the node in the median and 11 at most.
[At `e6ac10a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52940711296/job/163905948739)

The run at `c9c7e58` passed on the same day in 161 minutes, with block 981,620
as its root and 745 blocks between that and mainnet's tip. Its client was level
after 50 minutes, and the vault ready for a deposit after 94. Only four blocks
came in the hour after that. Settlement held the first two of them 21 minutes
after the node had the first, and the others still waited.
[At `c9c7e58`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52847787019/job/163597490365)

The run at `1b898ab` passed on 30 December in 156 minutes, with that block as
its root too. Its client was level after 45 minutes, and the vault ready for a
deposit after 89. Six blocks came in the hour after that, and Settlement held
five of them 11 minutes after the node in the median and 18 at most.
[At `1b898ab`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52763681868/job/163310571140)

The run at `5ee355f` passed on 29 December in 148 minutes, with block 981,576 as
its root. Its client was level after 35 minutes, and the vault ready for a
deposit after 81. Of the seven blocks in the hour after that, Settlement held
four 9 minutes after the node in the median and 19 at most.
[At `5ee355f`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52522242649/job/162494339987)

It was the first with what the programs learned to read since the day before:
the nodes' own warnings, a second pause, an announced change of the runtime,
sporks and the account's plasma. The account that deployed the module began
without fused QSR.

The run at `b539eec` passed on 28 December in 146 minutes, with block 981,468 as
its root. Its client was level after 35 minutes, and the vault ready for a
deposit after 79. Nine blocks came in the hour after that, and Settlement held
them 10 minutes after the node in the median and 30 at most.
[At `b539eec`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52377090050/job/162007784325)

The attempt before it, at `9648810`, never came to a devnet. One of the
contract's tests waited for the root to pass a block, and it never did. A block
has to lie 576 deep before the root passes it, and that depth counts work. The
difficulty had fallen by 5.9 percent at block 981,792, and the blocks after that
count for less: the 590 blocks above the root counted for 575. Whoever built the
module with the page's commands in those days would have waited for good. Since
`eb9643d` the test ends when the root rightly stays.
[Attempt](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52368121380/job/161976978091)

The run at `ae86c2e` passed on the same day in 145 minutes, with block 981,382
as its root. It was the first whose programs had the rules that the build wrote,
and the first that built the module twice. Its client was level after 36
minutes, and the vault ready for a deposit after 79. Eight blocks came in the
hour after that, and Settlement held them 15 minutes after the node in the
median and 28 at most.
[At `ae86c2e`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52259473286/job/161609519822)

The run at `19d561a` passed on the same day in 145 minutes too, with block
981,360 as its root. Its module, with code hash `0fb115a6…`, was the first that
comes out alike on every machine. A Mac built the same bytes afterwards, from
the root's height and the headers that a public explorer has there. The client
was level after 35 minutes, and the vault ready for a deposit after 79. Four
blocks came in the hour after that, and Settlement held them 10 minutes after
the node in the median and 22 at most.
[At `19d561a`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52233683728/job/161527036412)

The run at `c341dcc` passed on the same day in 146 minutes, with block 981,329
as its root. Its client was level after 36 minutes, and the vault ready for a
deposit after 80. Six blocks came in the hour after that, and Settlement held
them 11 minutes after the node in the median and 19 at most.
[At `c341dcc`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52203288211/job/161429834424)

The one before it, at `91caf96`, I stopped after three and a half hours. Its
node of headers had the first headers from a public node that stopped halfway,
and answered as if that were the whole chain. So the root was block 963,039,
four months old, and the client had 18,854 blocks to take. After three hours it
still lacked 16,350. Since `c341dcc` the program that picks the root refuses a
node whose newest block is three hours old or more.
[Stopped rehearsal](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52177633846/job/161347378896)

Two on 27 December had the same module but for its root and passed in 145
minutes each, with the vault ready for a deposit after 79. In the one at
`c003723` the relayer was a service for the first time and `light-deploy.ts`
deployed the module. Seven blocks came in the hour after the 79 minutes.
Settlement held them 11 minutes after the node in the median and 26 at most. In
the one at `2fe5332` the flow deployed the module itself, and the relayer was
one of its processes. The difficulty had just fallen by six percent, at block
981,792, among the 590 blocks that the client took.
[At `c003723`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52171963669/job/161328938287) and
[at `2fe5332`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52085443797/job/161051735015)

Two still earlier ones passed with room for 1,500 blocks, at `700827d` and at
`e23279b`. In the first the client was level after 35 minutes and the vault
ready for a deposit after an hour. Eight blocks came in the hour after that, and
Settlement held them 15 minutes after the node in the median and 24 at most.
[First](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52063307450/job/160981107605)
and
[second](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52066571465/job/160991444291)

The first rehearsal, at `bab47bc` on 26 December, had a module without that room
and took 95 minutes. Its client was level after 34 minutes.
[Rehearsal](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51863068228/job/160342338666)

## On the newer sources

The run at `a9e6f33` passed. The flow took 115 minutes once the devnet was up.
It deployed the module with code hash `4244b794…` twice, at inputs 0 and 22.
That is the artifact that the executor tests in the same job had run, and the
hash that `code-hash.txt` records. The table lists every checkpoint that was
proposed for the first vault. For the relayer's calls it gives the Momentum of
the round, and they landed a few Momentums later:

| Block | Proposed at Momentum | By | Then |
| ---: | ---: | --- | --- |
| 48 | 101 | The flow | Finalized after its delay |
| 96 | 264 | The flow | Too old at 349, so its finalization started a second delay. Finalized at 380 |
| 113 | 395 | The relayer's first run, which the flow then killed | Finalized by the second run at 425 |
| 114 | 437 | The second run | Finalized at 467 |
| 115 | 493 | The miner | Replaced by the third run at 502 |
| 116 | 503 | The third run | Finalized by the fourth run at 543 |
| 117 | 554 | The miner, before a pause | Settlement took no calls from 565 to 616. The miner's finalization at 617 only started a second delay, and the fifth run replaced the block at 626 |
| 119 | 627 | The fifth run | Finalized at 657 |
| 120 | 669 | The miner, while nobody settled | Replaced by the sixth run at 673, which saw it in the operator's own executor |
| 122 | about 676 | The sixth run | Finalized at 704, while Settlement still held block 119 |
| 170 | 731 | The seventh run, over 367 headers | It still waited when the flow ended |

The first instance of the relayer ran seven times, and its runs started with 0,
3, 6, 7, 8, 10 and 12 calls in its budget. Its 13 calls used 45,419,566 gas. It
raised `node-2-failed` in each of its first three runs, whose second node was
down, and `gateway` and `unsettled` during the outage. The second instance moved
the second vault's checkpoint to block 96 in four calls with 23,466,117 gas. It
raised `storage` and `funds` in its first round, and both cleared once the flow
had bought quota and sent it ZNN, which it received itself. The webhook got 11
requests and took 10 alerts, since it refused the failure unit's first attempt.

The other depositor used the owner's programs from the start. The first one
printed what its wallet would have had to pay, which is what Bitcoin Core had
mined. Then it admitted the output at input 11 and registered the deposit at
input 12.

The other depositor's second program recorded its refund at input 18 and claimed
it at input 20. The flow killed it then and started it again. The second run
waited out the claim's delay and had the deposit paid out at input 26. The
domain's executor relayed and released it, and it reached the owner's account.

While the seventh run sent its long call, three accounts kept the network busy.
The price of plasma was 3.11 times the lowest one when the call was in, and the
block that finished the payload paid 184,130 plasma where the lowest price is
56,852.

[Devnet run at `a9e6f33`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51504938421/job/159172264974)

The flow does more here than on the older devnet:

- A proposal that has waited for more than 60 Momentums waits a second delay, as
  that of block 96 does here.
- Settlement pauses while a miner's proposal waits. The contract of the older
  runs would have let the miner's block become the checkpoint right after such a
  pause.
- The domain's only executor stops, and the relayer goes on with one of its
  operator's own.
- One call carries 367 headers in two chunks. In the older runs a call held at
  most 185.
- A second deposit belongs to another account, whose owner's programs hand it
  over and get its refund.
- The network gets busy while the relayer sends its longest call.
- Each instance of the relayer gives a sign of life about once a minute, and the
  flow counts them at the end.

It came to that in steps, and each of these runs passed:

| Run | Minutes | What was new |
| --- | ---: | --- |
| [`c776e3e`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51461653593/job/159028254433) | 110 | The outage with the operator's own executor, which follows the domain's batches afterwards. The pause and the call in two chunks came in the days before |
| [`ce67246`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51462653833/job/159031632556) | 112 | The alert `funds`, and payments that the relayer's service receives itself |
| [`7646a97`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51470856737/job/159059364775) | 115 | The second deposit and its owner's program |
| [`62c1a35`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51477222549/job/159080768518) | 116 | That program finds the refund by its unspent output |
| [`f9f642b`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51478663052/job/159085555839) | 115 | The busy network, whose price the relayer pays |
| [`bbb3ac8`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51487268952/job/159114108899) | 116 | Signs of life of both instances |

[One attempt before them](https://github.com/edgepillar/zenon-btc-vault/actions/runs/51436360131/job/158942075388)
stopped at its last check. The operator's executor carried the name of the
pillar that settles the domain. It had cut three batches of its own during the
outage, and halted when that pillar settled the same calls in one.

On 27 December 2026 the same flow passed again at `c1cfa1f`, in 115 minutes. The
programs of both vaults share [`spv-client.ts`](spv-client.ts), which had
changed for the light vault.
[Devnet run](https://github.com/edgepillar/zenon-btc-vault/actions/runs/52026106162/job/160861367106)

## On the older devnet

The first entry describes the run at `d860a33` and its receipt in full. Each
later entry gives what changed from the run before it.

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
The run's receipt, like the latest one's in
[`spv-devnet-receipt.json`](spv-devnet-receipt.json), holds each call's send
hash, input index, batch, gas and evidence size, the proposals and their
Momentums, the proven checkpoint reads, the claim's Momentum, the L1 send and
receive of the refund, each relayer round's Momentum, state, action, reason,
gas, alerts and storage quota left, and the relayer's account, starts, exits,
alerts, budget and supervisor: its unit, its credential, the checks before the
first run, the automatic restarts and each end of the unit, its alert channel:
the webhook's requests, its deliveries and the failure unit's alert, and the
storage alert's limit with the first vault's quota at the end. For the second
vault it holds the contract, its deployment's input index, its checkpoint and
kept hashes, the quota it was bought, its quota before and after the purchase,
and the second instance's unit, account, refresh and polling intervals, start,
exit, end, budget, alerts, calls and rounds.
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
of the flow's calls cost 1 gas more, the advance with the public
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

A run at `e3feebc`, where the relayer service reads the vault's first
checkpoint from its configuration, which the flow sets to 0, made the same
calls at the same inputs with the same evidence sizes and the same gas as
at `5620fdd`, and its proposals and checkpoints held the same blocks. The
calls from the first instance's finalization of block 96 on ran one batch
earlier. That instance's second run waited in 19 rounds instead of 18
before it finalized block 113 and in 21, as there, before it finalized
block 114, so the instance had 51 rounds; the second instance had 18, one
idle round fewer. Every other round's action, target and alerts were as
there, the webhook received the same seven requests, its Momentums came 8
to 14 earlier, and the flow took 83 minutes.
[Devnet run at `e3feebc`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50700398037/job/156447694455)

A run at `816af36`, where three reserve leaves hold the first proposal's
quota while no proposal waits, admissions pay a fee and the relayer counts
the quota that each call needs, made the same calls at the same inputs with
the same evidence sizes as at `e3feebc`, and its proposals and checkpoints
held the same blocks. Every call cost 3,912 more gas for the larger module,
and the register 4,079. The reverted admission, which returned its fee
through the outbox, cost 7,634 more again, and the valid one, which checked
and claimed the fee, 8,736. Each finalization that passed the last proposal
cost 72,140 to 86,540 more again to write the reserve, and each next
proposal 54,261 to 59,336 more to remove it. The first proposal, which
writes the reserve with the first best tip and removes it, cost 92,177
more, and the replacement, which drops the proposal and makes another,
97,402. Each vault used 240 bytes more quota, for the reserve's three
leaves; the second vault used 1,076 bytes. The calls from the first
instance's finalization of block 96 on ran one batch later. The first
instance had 51 rounds and the second 18, as there. Three of the second
instance's idle rounds instead of two ran before the node reached block 114
and found that the checkpoint could move 17 blocks, and every other round's
action, target and alerts in both instances were as there. The webhook
received the same seven requests, its Momentums came three earlier to two
later, and the flow took 83 minutes.
[Devnet run at `816af36`](https://github.com/edgepillar/zenon-btc-vault/actions/runs/50715910880/job/156496919374)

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
