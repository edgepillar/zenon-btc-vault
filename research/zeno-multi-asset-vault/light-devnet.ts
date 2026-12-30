// Runs the vault that holds a Bitcoin light client on the isolated devnet, with a live Bitcoin Core node. No call gets
// more than the 2 million gas that an input has on a domain with validity proofs.
//
// Two wallets of Bitcoin Core, the depositor's and an operator's, share the release key of each deposit. The relayer,
// light-relayer-service.ts, runs with an account of its own as the service that the contract's page installs. No QSR is
// fused for that account at first. The relayer tells its operator so, and does proof of work for its first call. It
// puts the client into the contract, hands the headers over piece by piece and keeps the client's clock running. The
// depositor's own program, light-deposit.ts, says what to pay, the depositor's wallet pays it, and the program
// registers the deposit once the client has settled the payment. The depositor takes the one authorization, but no
// payout comes, so after the CSV delay the wallet takes the bitcoin back. Then the relayer is killed, Core mines a
// heavier branch that confirms this refund one block later, and Settlement's administrator pauses the domain. That
// block has a long coinbase, as those of a pool that pays its miners from it. The relayer starts again, tells its
// operator of the pause and sends nothing. Once the pause is over it answers with the branch, and the refund's old
// proof stops working. The depositor's other program, light-refund.ts, waits until the new branch has led for the
// contract's delay, hands the coinbase over in two pieces and gets the deposit back. By then the administrator has
// paused what Settlement pays out. Somebody outside sees that, and the depositor's program hands nothing over. The
// executor has stopped when the pause ends, so nobody relays the withdrawal but vault-withdraw.ts, with the depositor's
// own account. Then the relayer's process ends as in a crash, and systemd starts it again while its Zenon node is down.
//
// Meanwhile the administrator has announced a change of the domain's runtime. The relayer tells its operator, and somebody
// outside sees it. The depositor's program asks for no bitcoin then, unless the depositor names the change. It goes into
// force, and the vault goes on.
//
// The depositor then hands two more deposits over from the same account. While the call for the first of them is on its
// way, the domain's executor and its gateway stop, and the program is killed. Started again, it sees a state without its
// call, as the gateway is back before the executor, and must not make the call again.
//
// The programs reach their Zenon node by WebSocket. Twice that connection breaks for a while right after the node has taken
// a call and before it answers, once under the relayer and once while the depositor's program registers a deposit. Neither
// knows then whether its call went out. Both have to find it once the node is back, and may not make it again.
//
// The other one is in QSR. Settlement takes none until its administrator has set how much a batch may pay out, and the
// program says so before that. The depositor's account receives the QSR with the program that the page names.
//
// That deposit is paid out. light-release.ts, the program of whoever signs a payout, waits until Settlement has finalized
// the depositor's authorization and says that the payout may go out. Both wallets sign it, the operator's pays the fee, and
// Core takes it before a refund could come.
//
// Then the operator runs an executor of its own, and the relayer looks at that one too. The domain's executor and its
// gateway stop once more, and now the relayer still sees that the client has the blocks that it hands over. When the
// operator's own executor stops, it goes by what Settlement holds. It tells its operator of both. The depositor's program,
// with the same executor in its configuration, sees its deposit both times as well.
//
// At last the network goes on with a spork that no node here knows. All of them have to stand right below it and still
// answer, and a program has to name the spork. Nothing can follow that.
import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { mkdir, writeFile } from "node:fs/promises"
import { createServer } from "node:net"
import { join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { GatewayClient, nodeSendSource, nodeSettlementSource } from "zeno-client"
import { AccountBlockTemplate, Address, QSR_ZTS, settlement } from "znn-typescript-sdk"
import {
  DOMAIN_ID, FUSE_QSR, GATEWAY_DEV2_URL, RAISED_DOMAIN_FIELDS, domainRegistration, keyPair, publishBlock, sendAndWait, waitFor,
  waitHeight,
} from "../src/devnet.js"
import {
  ZNN_ASSET, caughtUp, compose, docker, expectStatus, flow, send, serviceContainer, startExecutor, user, type Ctx,
} from "./lib.js"
import type { LightDepositConfig } from "./light-deposit.js"
import { bitcoinVersion, hex, newestBlock, openVault, python, saveReceipt, type Args } from "./light-flow.js"
import { cookieDirectory } from "./light-service.js"

const [artifact, work, repo] = process.argv.slice(2)
// The contract's errors, and vault-spv's for a block that is not in the best chain.
const BITCOIN_EVIDENCE = 1
const REGISTERED = 10
const CLOSED = 13
const MISSING_PIECE = 14
// For how long nobody reaches the Zenon node after a cut, in milliseconds.
const CUT = 20_000
const BLOCK_NOT_IN_CHAIN = "06"
// How many blocks the payout has for itself.
const PAYOUT_BLOCKS = 2
// The run's blocks have times right after regtest's genesis block. In minutes, a century.
const AGE = 100 * 366 * 24 * 60
// What a watcher from outside puts up with. The relayer here lets the client's clock stand for some Momentums.
const LIMITS = { behind: 4, silent: 90, waiting: 90, storage: 16_384, room: 96 }
// The storage of some 120 blocks and of the room for more, and the vaults' records.
const STORAGE = 196_608n
// The relayer looks at its node every ten seconds. The devnet settles about a batch a minute, and with inputs as often its
// backlog would never shrink. So the relayer sends one only when the client's clock would stand, which it then does for
// some Momentums.
const RELAYER = { intervalMs: 10_000, lagAlert: 3, margin: 0, storageAlert: 16_384, gasPerDay: 1_000_000_000 }
// The depositor's programs look as often. The payments and the refund lie above block 90.
const OWNER = { intervalMs: 10_000, from: 90 }

// Two deposits are seven ZNN each, and one is fifty QSR. Each stands for 0.0125 BTC.
const DEPOSIT = 700_000_000
const DEPOSIT_QSR = 5_000_000_000
const SATS = 1_250_000
const RECIPIENT = "42".repeat(32)
const SPORK = "unknown-to-every-node"
// After how many Momentums the devnet's administrator can set a bound that there was none for.
const SOFT_DELAY = 6

type Terms = LightDepositConfig["deposit"]

interface Payment {
  fundingTxidRpc: string
  fundingHeight: number
  outputKey: string
  tip: number
}

// What has to have begun by now ends within a minute, or never.
const within = async <T>(what: string, awaited: Promise<T>) =>
  await Promise.race([awaited, sleep(60_000).then(() => assert.fail(`Timed out waiting for ${what}`))])

async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => resolve())
  })
  const address = server.address()
  assert.ok(address !== null && typeof address === "object")
  await new Promise<void>((resolve) => server.close(() => resolve()))
  return address.port
}

async function startBitcoin() {
  const datadir = join(work, "light-bitcoin")
  await mkdir(datadir, { mode: 0o700 })
  const port = await freePort()
  // The relayer's user reads the cookie as a member of the node's group.
  const cookie = join(await cookieDirectory("bitcoind"), ".cookie")
  const node = spawn(join(work, "bitcoind"), [
    "-regtest", `-datadir=${datadir}`, "-server", "-networkactive=0", "-listen=0", "-dnsseed=0", "-fixedseeds=0",
    "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", `-rpcport=${port}`, `-rpccookiefile=${cookie}`,
    "-rpccookieperms=group", "-printtoconsole=0",
  ], { cwd: datadir, stdio: "ignore" })
  const version = await waitFor("Bitcoin Core's regtest RPC", 30_000, async () => {
    assert.equal(node.exitCode, null, "Bitcoin Core exited during startup")
    return await bitcoinVersion({ rpcPort: port, cookie })
  })
  return { port, cookie, version, stop: () => node.kill("SIGTERM") }
}

async function lightVault(ctx: Ctx) {
  const stranger = keyPair("admin")
  const bitcoin = await startBitcoin()
  const { port: rpcPort, cookie } = bitcoin
  // The first of the relayer's Bitcoin nodes does not answer, so it follows the second one and says so to its operator.
  const vault = await openVault(ctx, {
    artifact, work, repo, storage: STORAGE,
    relayer: { ...RELAYER, bitcoin: [{ rpcPort: 1, cookie }, { rpcPort, cookie }] }, poor: true,
    owner: { ...OWNER, bitcoin: { rpcPort, cookie } },
  }).catch((error: unknown) => {
    bitcoin.stop()
    throw error
  })
  const { call, open, peek, head, roomFor, relayer, rounds, rules, runDeposit, runRelease, status, paidBack, receive, late } = vault
  const level = (height: number) => {
    const key = Buffer.from("level/0000")
    key.writeUInt32BE(height, 6)
    return hex(key)
  }
  const node = ["--rpc-port", String(rpcPort), "--cookie", cookie]
  const wallets = async <T>(...command: string[]) => await python<T>(repo, ["tests.light_wallets", ...node, ...command])
  const prove = async (txid: string, ...flags: string[]) => {
    const { root } = await head()
    return await python<{ height: number; evidence: string }>(repo, [
      "vault_evidence.light_relayer", ...node, "prove", "--txid", txid, "--root", String(root),
      "--kept", String(rules.client.kept), ...flags,
    ])
  }
  const waitForTip = async (tip: number) => await waitFor(`the client to reach block ${tip}`, 60 * 60_000, async () =>
    (await peek())?.tip === tip ? true : undefined)
  try {
    const coins = await wallets<{ tip: number }>("start")
    const told = async (since: number, state: "raised" | "cleared", start = "", key = "failed") =>
      await waitFor(`the relayer to say that it has ${state} the alert ${key}`, 600_000, async () =>
        relayer.alerts.slice(since).some((alert) => alert.key === key && alert.state === state && alert.message.startsWith(start))
          ? true : undefined)
    await relayer.start()
    // Nothing is fused for the relayer. It says so and does proof of work for its first call, until somebody fuses QSR.
    const began = Date.now()
    await told(0, "raised", `The QSR fused for the relayer's account ${relayer.address} gives 0 plasma`, "plasma")
    await sendAndWait(stranger, ctx.zenon.embedded.plasma.fuse(Address.parse(relayer.address), FUSE_QSR))
    await told(0, "cleared", "", "plasma")
    const worked = await waitFor("the relayer's first call", 600_000, async () => vault.relayed[0])
    assert.equal(await vault.proved("the relayer's first call", relayer.address, began), worked.sendHash)
    await waitForTip(coins.tip)
    await roomFor(LIMITS.room)
    assert.deepEqual(await status("status-1.json", LIMITS), { ended: 0, deposit: null, findings: [] })
    await late("light-status", "LIGHT_STATUS", "status-1.json")

    // The depositor's program says what to pay. Once the wallet has paid that and the client has settled it, the program
    // hands the deposit over.
    const zenons: Pick<Terms, "asset" | "amount"> = { asset: "ZNN", amount: DEPOSIT }
    const pay = async (index: number, file: string, coin = zenons) => {
      const { refundKey, cooperativeKey } = await wallets<{ refundKey: string; cooperativeKey: string }>("keys", String(index))
      const terms: Terms = { ...coin, sats: SATS, recipient: RECIPIENT, refundKey, cooperativeKey }
      const asked = await runDeposit(file, terms)
      assert.deepEqual([asked.ended, asked.steps, asked.made], [0, ["pay"], []])
      const payment = await wallets<Payment>("pay", JSON.stringify(asked.payment))
      return { ...payment, terms: { ...terms, txid: payment.fundingTxidRpc } }
    }
    // The relayer loses its node right after its next call, and finds that call once the node is back.
    const relayerCut = vault.links.relayer.cutAtCall(CUT)
    const first = await pay(0, "payment.json")
    await late("light-deposit", "LIGHT_DEPOSIT", "payment.json")
    const handedOver = await runDeposit("deposit.json", first.terms)
    assert.deepEqual([handedOver.ended, handedOver.steps], [0, ["register", "registered"]])
    assert.deepEqual(handedOver.made.map(({ method, status }) => [method, status]), [["register", "SUCCESS"]])
    const relayersCall = await within("the relayer to lose its node", relayerCut)
    assert.ok(vault.relayed.some(({ sendHash }) => sendHash === relayersCall), "The relayer lost sight of its call")

    const funding = await prove(first.fundingTxidRpc)
    const recipient = Buffer.from(RECIPIENT, "hex")
    const register: Args = [
      0n, BigInt(SATS), user.address.toString(), recipient, Buffer.from(first.outputKey, "hex"),
      Buffer.from(first.terms.refundKey, "hex"), Buffer.from(funding.evidence, "hex"),
    ]
    const deposit = BigInt(DEPOSIT + rules.fees.ZNN)
    // Another account cannot use the funding, and neither can the depositor again. Both get their deposits back.
    await call(stranger, "register", register, { deposit, abortCode: 8, outbox: 1 })
    await call(user, "register", register, { deposit, abortCode: REGISTERED, outbox: 1 })
    // Blocks that the client has already only keep its clock running, so a second relayer does no harm. The evidence starts
    // with a height, a count and the funding's header.
    const header = Buffer.from(funding.evidence, "hex").subarray(6, 86)
    const record = Buffer.concat([header.subarray(0, 4), header.subarray(36, 72), header.subarray(76)])
    await call(stranger, "relay", [BigInt(funding.height - 1), header.subarray(4, 36), record])
    // The contract takes a txid in the order of its bytes, which Bitcoin Core shows reversed.
    const outpoint: Args = [Buffer.from(first.fundingTxidRpc, "hex").reverse(), 0n]
    const authorize: Args = [...outpoint, ZNN_ASSET.getBytes(), BigInt(SATS), recipient]
    await call(user, "authorize", authorize)
    await call(user, "authorize", authorize, { abortCode: CLOSED })

    // No payout comes, so the depositor's wallet takes the bitcoin back.
    const main = await wallets<{ refundTxidRpc: string; refundHeight: number; tip: number }>("back", first.fundingTxidRpc)
    assert.equal(main.refundHeight, first.fundingHeight + rules.csvDelay)
    await waitForTip(main.tip)
    const old = await prove(main.refundTxidRpc, "--witness")
    assert.equal(old.height, main.refundHeight)
    // The relayer keeps nothing that it could not read again but its budget, and what its operator waits to hear the end of.
    // It loses its node, says so, and writes that down. Then it ends as well, and only the next one can say that it is over.
    let heard = relayer.alerts.length
    const restore = vault.links.relayer.cut()
    await told(heard, "raised", "The Zenon node does not answer: ")
    await sleep(5_000)
    assert.deepEqual(await relayer.end("SIGKILL"), [null, "SIGKILL"])
    await restore()
    const fork = await wallets<{ refundHeight: number; tip: number }>("fork", main.refundTxidRpc, String(main.refundHeight))
    // Settlement's administrator pauses the domain before the relayer is back. The relayer tells its operator, keeps the
    // whole answer to the branch back, and sends it once the pause is over.
    const setPause = (active: boolean, scope: number = settlement.PauseScope.PAUSE_SUBMIT) =>
      send(stranger, ctx.zenon.embedded.settlement.pause(DOMAIN_ID, false, scope, active))
    await setPause(true)
    const before = rounds.length
    heard = relayer.alerts.length
    const answers = () => rounds.slice(before).filter(({ kind }) => kind === "answer")
    await relayer.start()
    await waitFor("the relayer to wait for the end of the pause", 600_000, async () => answers().length >= 3 ? true : undefined)
    await told(heard, "cleared")
    // Somebody outside sees both, and the program ends with an error for them.
    const paused = await status("status-2.json", LIMITS, first.fundingTxidRpc)
    assert.deepEqual([paused.ended, paused.deposit], [1, "authorized"])
    for (const finding of ["closed", "branch"]) assert.ok(paused.findings.includes(finding), finding)
    await setPause(false)
    await waitForTip(fork.tip)
    assert.deepEqual(answers().slice(0, 3).map(({ blocks }) => blocks?.[0]), Array(3).fill(main.refundHeight))
    // The administrator announces another runtime for the domain. That can go into force after a delay, with the same call.
    const { settlement: administered } = ctx.zenon.embedded
    const reconfigure = () => send(stranger, administered.registerDomain(domainRegistration(RAISED_DOMAIN_FIELDS)))
    const COMING = "The domain's runtime changes at Momentum "
    heard = relayer.alerts.length
    await reconfigure()
    await told(heard, "raised", COMING, "change")
    const watched = await status("status-change.json", LIMITS)
    assert.ok(watched.ended === 1 && watched.findings.includes("change"), JSON.stringify(watched))
    // The coinbase of this block does not fit one call.
    const refunding = await prove(main.refundTxidRpc, "--witness", "--apart")
    assert.equal(refunding.height, fork.refundHeight)
    const refund = (evidence: string): Args => [...outpoint, Buffer.from(evidence, "hex")]
    await call(user, "refund", refund(old.evidence), { abortCode: BITCOIN_EVIDENCE, returnData: BLOCK_NOT_IN_CHAIN })
    await call(user, "refund", refund(refunding.evidence), { abortCode: MISSING_PIECE })

    // The depositor's program waits for the delay, and proves the refund wherever the root is by then. Settlement does not pay
    // it out at first, and says so to everybody. Then nobody but the depositor is left to bring it to L1.
    await setPause(true, settlement.PauseScope.PAUSE_RELAY)
    const back = await paidBack({ txid: first.fundingTxidRpc, refunds: [main.refundTxidRpc] }, BigInt(DEPOSIT), async () => {
      const seen = await status("status-unpaid.json", LIMITS)
      assert.ok(seen.ended === 1 && seen.findings.includes("unpaid"), JSON.stringify(seen))
      const barred = await runDeposit("unpaid.json", { ...first.terms, txid: undefined }, ({ reason }, kill) => {
        if (reason.startsWith("Settlement pays nothing out until Momentum ")) kill()
      })
      assert.deepEqual([barred.ended, barred.payment], [null, undefined])
      await docker("stop", ctx.executor)
      await setPause(false, settlement.PauseScope.PAUSE_RELAY)
    }, 2)
    await startExecutor(ctx.executor)
    const { evidence } = await prove(main.refundTxidRpc, "--witness", "--apart")
    await call(user, "refund", refund(evidence), { abortCode: CLOSED })
    // Nobody has to start a relayer again whose process has ended by itself, also while its node is still down.
    const nodeIsBack = vault.links.relayer.cut()
    assert.deepEqual(await relayer.crash(), [null, "SIGKILL"])
    heard = relayer.alerts.length
    await told(heard, "raised", "The Zenon node does not answer: ")
    await nodeIsBack()
    await told(heard, "cleared")

    // No bitcoin goes out before a change that the depositor does not know. One that names it goes on.
    const terms = { ...first.terms, txid: undefined }
    const reasons: string[] = []
    const held = await runDeposit("unknown-change.json", terms, ({ reason }, kill) => {
      reasons.push(reason)
      if (reason.startsWith(COMING)) kill()
    })
    const [, at, knownChange] = /^\D*(\d+) at the earliest, as announced under the hash ([0-9a-f]{64})\. /.exec(reasons.at(-1) ?? "") ?? []
    assert.ok(knownChange !== undefined && held.payment === undefined, `The program did not wait for the change: ${reasons.join(". ")}`)
    const knowing = await runDeposit("known-change.json", terms, undefined, { knownChange })
    assert.deepEqual([knowing.ended, knowing.steps, knowing.payment === undefined], [0, ["pay"], false])
    // It goes into force, and everything after this runs on the new runtime.
    await waitHeight(Number(at))
    heard = relayer.alerts.length
    await reconfigure()
    await told(heard, "cleared", "", "change")
    const { stfSpecHash } = await administered.getDomainInfo(DOMAIN_ID) ?? {}
    assert.equal(stfSpecHash?.toString(), settlement.computeStfSpecHash(RAISED_DOMAIN_FIELDS).toString())

    const other = await pay(2, "other-payment.json")
    // No QSR has gone into the domain so far, and none could.
    const coin = { asset: "QSR", amount: DEPOSIT_QSR } as const
    const refusals: string[] = []
    const barred = await runDeposit("no-qsr.json", { ...terms, ...coin }, ({ step, reason }) => {
      if (step === "refused") refusals.push(reason)
    })
    assert.deepEqual([barred.ended, barred.payment, refusals.length], [1, undefined, 1])
    assert.match(refusals[0] ?? "", /^Settlement takes no QSR on this domain, /)
    // The administrator announces the bound, and sets it with the same call after a delay.
    const qsr = settlement.assetIdFromZts(QSR_ZTS)
    const bound = async () => (await administered.getAssetInfo(DOMAIN_ID, qsr))?.maxBatchWithdrawal
    const setBound = () => send(stranger, administered.setAssetConfig(DOMAIN_ID, qsr, BigInt(DEPOSIT_QSR)))
    await setBound()
    assert.equal(await bound(), undefined)
    const { height: announced } = await ctx.zenon.ledger.getFrontierMomentum()
    await waitHeight(Number(announced) + SOFT_DELAY)
    await setBound()
    assert.equal(await bound(), BigInt(DEPOSIT_QSR))
    const sentQsr = BigInt(DEPOSIT_QSR + rules.fees.QSR)
    await publishBlock(stranger, AccountBlockTemplate.send(user.address, QSR_ZTS, sentQsr))
    await waitFor("the QSR to wait for the depositor", 180_000, async () =>
      (await ctx.zenon.ledger.getUnreceivedBlocksByAddress(user.address)).list
        .some(({ tokenStandard }) => tokenStandard.toString() === QSR_ZTS.toString()) ? true : undefined)
    const { received } = await receive("no-qsr.json")
    assert.deepEqual(received.filter(({ token }) => token === "QSR").map(({ amount, from }) => [amount, from]),
      [[sentQsr.toString(), stranger.address.toString()]])
    const second = await pay(1, "second-payment.json", coin)
    // Whoever signs the payout watches from the start, and lets nothing out before the authorization.
    const releasing = runRelease("release.json", second.terms, PAYOUT_BLOCKS, AGE)
    // Settlement takes the call for the other deposit while nothing runs it and nobody shows the state.
    const domainGateway = await serviceContainer("gateway")
    const earlier = await newestBlock(ctx)
    const outage: { stopped?: Promise<string>; kill?: () => void } = {}
    const killed = runDeposit("other.json", other.terms, ({ step }, kill) => {
      if (step !== "register") return
      outage.stopped = docker("stop", ctx.executor, domainGateway)
      outage.kill = kill
    })
    const lost = await waitFor("Settlement to receive a call while nothing runs it", 60 * 60_000, async () => {
      const newest = await newestBlock(ctx)
      return newest.height > earlier.height && newest.received ? newest : undefined
    })
    await outage.stopped
    // The relayer goes without the state meanwhile, and tells its operator why.
    const silent = await waitFor("the relayer to say that no gateway answers", 300_000, async () =>
      relayer.alerts.find(({ key, message }) => key === "failed" && message.startsWith("The gateway does not answer: ")))
    outage.kill?.()
    assert.deepEqual([(await killed).ended, (await killed).made], [null, []])
    await docker("start", domainGateway)
    await waitFor("the gateway to show the state again", 300_000, async () => await peek())
    let lacked = false
    const again = runDeposit("other-again.json", other.terms, ({ reason }) => {
      lacked ||= reason === `The vault's state may lack the account's last call ${lost.hash}`
    })
    const handingOver = runDeposit("second.json", { ...second.terms, authorize: true })
    await waitFor("the program to see that its call is missing", 300_000, async () => lacked ? true : undefined)
    // The next call is the other deposit's, whose program does not hear that the node has taken it.
    const ownerCut = vault.links.owner.cutAtCall(CUT)
    await startExecutor(ctx.executor)
    const [found, handedOverToo] = [await again, await handingOver]
    const ownersCall = await within("the depositor's program to lose its node", ownerCut)
    assert.equal(handedOverToo.made[0]?.sendHash, ownersCall)
    // A round can fail while the gateway and the node are some batches apart.
    const acted = (steps: string[]) => steps.filter((step) => step !== "failed")
    assert.deepEqual([found.ended, acted(found.steps), found.made], [0, ["registered"], []])
    assert.deepEqual([handedOverToo.ended, acted(handedOverToo.steps)], [0, ["register", "authorize", "authorized"]])
    assert.deepEqual(handedOverToo.made.map(({ method, status }) => [method, status]), [["register", "SUCCESS"], ["authorize", "SUCCESS"]])
    const receipt = (await ctx.gateway.getReceipt(lost.hash)).unverified
    expectStatus(receipt, "SUCCESS")
    // Both deposits and the authorization are one call each.
    assert.equal((await newestBlock(ctx)).height, lost.height + 2)
    assert.equal(lost.height, earlier.height + 1)
    const released = await releasing
    assert.deepEqual([released.ended, released.steps.at(-1), released.made], [0, "release", []])
    // Its rounds fail while the gateway or the node is down, and not each time that Settlement has just finalized a batch.
    const failures = released.steps.filter((step) => step === "failed").length
    assert.ok(failures <= 4, `${failures} rounds of the release's program failed`)
    const { payout } = released
    assert.deepEqual([payout?.txid, payout?.sats, payout?.script, payout?.before],
      [second.fundingTxidRpc, SATS, `5120${RECIPIENT}`, second.fundingHeight + rules.csvDelay])
    const file = join(work, "payout.json")
    await writeFile(file, JSON.stringify(payout), { flag: "wx" })
    const paid = await wallets<{ payoutTxidRpc: string; payoutHeight: number; signers: number; feeTxidRpc: string; feeSats: number }>(
      "payout", file, "--blocks", String(PAYOUT_BLOCKS),
    )
    assert.ok(paid.payoutHeight + PAYOUT_BLOCKS <= second.fundingHeight + rules.csvDelay)
    await waitForTip(paid.payoutHeight)
    assert.deepEqual(await status("status-3.json", LIMITS, second.fundingTxidRpc), { ended: 0, deposit: "authorized", findings: [] })

    // The operator's own executor has the name of a pillar that settles nothing here. The next process of the relayer looks at
    // it as well.
    const startOwn = async () => {
      await compose("start", "executor-dev2")
      const id = await serviceContainer("executor-dev2")
      await startExecutor(id)
      return id
    }
    const ownExecutor = await startOwn()
    await docker("start", await serviceContainer("gateway-dev2"))
    const ownGateway = await GatewayClient.connect(GATEWAY_DEV2_URL, {
      settlement: nodeSettlementSource(ctx.zenon.ledger), sends: nodeSendSource(ctx.zenon.ledger),
    })
    await caughtUp(ctx, ownGateway, ownExecutor, "the operator's executor", 600_000)
    assert.deepEqual(await relayer.end("SIGTERM"), [0, null])
    await relayer.change((config) => ({ ...config, zenon: { ...config.zenon, executor: GATEWAY_DEV2_URL } }))
    heard = relayer.alerts.length
    await relayer.start()
    // Nobody settles the domain, and its gateway shows nothing. Four blocks are enough for a call of their own.
    await docker("stop", ctx.executor, domainGateway)
    await told(heard, "raised", "The domain's gateway shows no state: ", "gateway")
    const unseen = vault.relayed.length
    const mined = await wallets<{ tip: number }>("mine", "4")
    const alone = await waitFor("the relayer to see its call in its own executor", 600_000, async () =>
      vault.relayed.slice(unseen).find(({ method }) => method === "relay"))
    // The depositor's program finds its deposit in the state of that executor.
    const beside = { zenon: { ...vault.zenon, executor: GATEWAY_DEV2_URL } }
    const inOwn = await runDeposit("beside-1.json", { ...second.terms, authorize: true }, undefined, beside)
    assert.deepEqual([inOwn.ended, acted(inOwn.steps), inOwn.made], [0, ["authorized"], []])
    await docker("start", domainGateway)
    await startExecutor(ctx.executor)
    await told(heard, "cleared", "", "gateway")
    await waitForTip(mined.tip)
    // Now its own executor stops, and the relayer sees that Settlement holds more than that one shows.
    heard = relayer.alerts.length
    await docker("stop", ownExecutor)
    await told(heard, "raised", "The own executor shows no newer state: ", "executor")
    const inSettled = await runDeposit("beside-2.json", { ...second.terms, authorize: true }, undefined, beside)
    assert.deepEqual([inSettled.ended, acted(inSettled.steps), inSettled.made], [0, ["authorized"], []])
    await startOwn()
    await told(heard, "cleared", "", "executor")

    assert.deepEqual(await relayer.end("SIGTERM"), [0, null])
    // A read can fail for a moment while the gateway and the node are some batches apart, and the domain's inputs wait long
    // enough here for the relayer to say so. Nothing else went wrong but the outages.
    const raised = relayer.alerts
    const keys = [...new Set(raised.map(({ key }) => key))].filter((key) => key !== "failed" && key !== "unsettled")
    assert.deepEqual(keys.sort(), ["change", "executor", "gateway", "node-1-failed", "paused", "plasma"])
    const states = (alert: string) => raised.filter(({ key }) => key === alert).map(({ state }) => state)
    // Each of the relayer's processes says it again, and it stays so.
    assert.deepEqual(states("node-1-failed"), Array(4).fill("raised"))
    assert.deepEqual(states("plasma"), ["raised", "cleared"])
    assert.deepEqual(states("paused"), ["raised", "cleared"])
    assert.deepEqual(states("change"), ["raised", "raised", "cleared"])
    assert.ok(vault.relayed.every(({ status }) => status === "SUCCESS"))
    // It gives a sign of life about once a minute.
    assert.ok(relayer.signs() >= 30, `The relayer gave ${relayer.signs()} signs of life`)
    // The root follows, and of the blocks that it has passed every eighth keeps its hash.
    const last = await head()
    const read = await open()
    assert.ok(last.root >= 90, `The root is at ${last.root} only`)
    const kept = last.root - last.root % rules.client.kept
    assert.equal((await read(level(kept)))?.length, 64)
    assert.equal(await read(level(kept - 1)), null)
    const receipts = await vault.receipt()

    // The devnet's genesis gives the first pillar's account the sporks.
    const governor = keyPair("producer")
    const { ledger, embedded: { plasma, spork } } = ctx.zenon
    await sendAndWait(stranger, plasma.fuse(governor.address, FUSE_QSR))
    const { hash: id } = await sendAndWait(governor, spork.createSpork(SPORK, "No version of the node knows this one"))
    await sendAndWait(governor, spork.activateSpork(id))
    const enforced = await waitFor("the spork to be activated", 120_000, async () =>
      (await spork.getAll()).list.find(({ name, activated }) => name === SPORK && activated)?.enforcementHeight)
    const newest = async () => Number((await ledger.getFrontierMomentum()).height)
    await waitFor("the nodes to reach the spork", 300_000, async () => await newest() >= enforced - 1 ? true : undefined)
    // Four Momentums would come in that time.
    await sleep(40_000)
    assert.equal(await newest(), enforced - 1)
    await late("light-status", "LIGHT_STATUS", "status-1.json", `The Zenon node stands at Momentum ${enforced - 1}, .* spork "${SPORK}"`)

    await saveReceipt(join(work, "light-vault-devnet.json"), "LIGHT_VAULT_DEVNET", {
      schema: "zenon-btc-vault/light-vault-devnet/v16", bitcoinCore: bitcoin.version,
      // A piece that waited for the end of the pause counts once.
      answers: new Set(answers().map(({ blocks }) => blocks?.[0])).size,
      refund: { height: refunding.height, txid: main.refundTxidRpc, ...back },
      outage: {
        sendHash: lost.hash, globalInputIndex: Number(receipt.globalInputIndex), batchId: Number(receipt.batchId), told: silent.message,
      },
      cuts: { relayer: relayersCall, owner: ownersCall }, change: { hash: knownChange, at: Number(at) },
      beside: { sendHash: alone.sendHash, tip: mined.tip }, spork: { id: id.toString(), at: enforced }, signs: relayer.signs(),
      payout: {
        ...coin, height: paid.payoutHeight, txid: paid.payoutTxidRpc, refundFrom: second.fundingHeight + rules.csvDelay,
        signers: paid.signers, feeTxid: paid.feeTxidRpc, feeSats: paid.feeSats,
      },
      ...receipts,
    })
  } finally {
    bitcoin.stop()
  }
}

flow("light-vault-devnet", lightVault)
