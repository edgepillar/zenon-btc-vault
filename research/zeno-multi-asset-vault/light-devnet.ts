// Runs the vault that holds a Bitcoin light client on the isolated devnet, with a live Bitcoin Core node. No call gets
// more than the 2 million gas that an input has on a domain with validity proofs.
//
// Bitcoin Core regtest mines the vault's funding and CSV refund for the devnet's chain ID and depositor. The relayer,
// light-relayer-service.ts, runs as a process of its own with an account of its own. It puts the client into the contract,
// hands the headers over piece by piece and keeps the client's clock running. The depositor's own program,
// light-deposit.ts, says what to pay and registers the deposit once the client has settled the funding, and the depositor
// takes the one authorization. Then the relayer is killed, Core mines a heavier branch that confirms the refund one block
// later, and Settlement's administrator pauses the domain. The relayer starts again, tells its operator of the pause and
// sends nothing. Once the pause is over it answers with the branch, and the refund's old proof stops working. The
// depositor's other program, light-refund.ts, waits until the new branch has led for the contract's delay and gets the
// deposit back. The withdrawal is relayed, released and received on L1.
import assert from "node:assert/strict"
import { execFile, spawn } from "node:child_process"
import { randomBytes } from "node:crypto"
import { mkdir, readFile, writeFile } from "node:fs/promises"
import { createServer } from "node:net"
import { join } from "node:path"
import { createInterface } from "node:readline"
import { promisify } from "node:util"
import { contractId, parseInterface, prepareCall, prepareDeploy, sha3, type ReceiptResult, type Tag } from "zeno-client"
import { AccountBlockTemplate, Hash, KeyFile, KeyStore, ZNN_ZTS, settlement, type KeyPair } from "znn-typescript-sdk"
import {
  ACCOUNTS, CHAIN_ID, DOMAIN_ID, FUSE_QSR, GATEWAY_URL, MNEMONIC, NODE_URL, RUNTIME_CONFIG, keyPair, sendAndWait, waitFor,
} from "../src/devnet.js"
import {
  IMMUTABLE_METADATA, ZNN_ASSET, buyStorage, expectStatus, flow, relay, release, send, stageChunked, track, user, verified, type Ctx,
  type Tracked,
} from "./lib.js"
import type { LightDepositConfig } from "./light-deposit.js"
import type { LightOwnerConfig } from "./light-owner.js"
import type { LightRefundConfig } from "./light-refund.js"
import type { LightRound } from "./light-relayer.js"
import type { LightServiceConfig } from "./light-relayer-service.js"
import { retried, type CallRecord as ProgramCall } from "./spv-client.js"
import type { Alert } from "./spv-relayer.js"

const [artifact, work, repo] = process.argv.slice(2)
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")
const run = promisify(execFile)

// What an input gets on a domain with validity proofs.
const INPUT_GAS = 2_000_000n
// Of the blocks below its root the client keeps the hash of every eighth.
const KEPT = 8
// The contract's errors, and vault-spv's for a block that is not in the best chain.
const BITCOIN_EVIDENCE = 1
const TOO_EARLY = 7
const REGISTERED = 10
const CLOSED = 13
const BLOCK_NOT_IN_CHAIN = "06"
// The storage of some 120 blocks with their proofs' heights, and the vault's record.
const STORAGE = 131_072n
// The relayer's account, above those that the devnet uses. It looks at its node every ten seconds and gives a call half an
// hour to show in the state. The devnet settles about a batch a minute, and with inputs as often its backlog would never
// shrink. So the relayer sends one only when the client's clock would stand, which it then does for some Momentums.
const RELAYER_ACCOUNT = 12
const RELAYER = { intervalMs: 10_000, lagAlert: 3, margin: 0, lost: 180, storageAlert: 16_384 }
const RELAYER_GAS_PER_DAY = 1_000_000_000
// The depositor's programs look as often. The funding and the refund lie above block 90.
const OWNER = { intervalMs: 10_000, from: 90 }

type Args = Parameters<typeof prepareCall>[2]

interface MainBranch {
  fundingTxidRpc: string
  fundingTxid: string
  fundingVout: number
  payoutSats: number
  recipient: string
  outputKey: string
  refundKey: string
  cooperativeKey: string
  commitment: string
  refundTxidRpc: string
  refundHeight: number
  tip: number
}

interface CallRecord {
  method: string
  caller: string
  payloadBytes: number
  status: string
  abortCode: number
  gasUsed: number
  globalInputIndex: number
  batchId: number
  sendHash: string
}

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
  const node = spawn(join(work, "bitcoind"), [
    "-regtest", `-datadir=${datadir}`, "-server", "-networkactive=0", "-listen=0", "-dnsseed=0", "-fixedseeds=0",
    "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", `-rpcport=${port}`, "-disablewallet=1", "-printtoconsole=0",
  ], { cwd: datadir, stdio: "ignore" })
  const cookie = join(datadir, "regtest", ".cookie")
  const version = await waitFor("Bitcoin Core's regtest RPC", 30_000, async () => {
    assert.equal(node.exitCode, null, "Bitcoin Core exited during startup")
    const auth = Buffer.from((await readFile(cookie, "utf8")).trim()).toString("base64")
    const reply = await fetch(`http://127.0.0.1:${port}/`, {
      method: "POST",
      headers: { Authorization: `Basic ${auth}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getnetworkinfo", params: [] }),
    })
    if (!reply.ok) return undefined
    const { result } = (await reply.json()) as { result: { subversion: string } }
    return result.subversion
  })
  return { port, cookie, version, stop: () => node.kill("SIGTERM") }
}

// Runs a repository module and returns the JSON on its last line of output.
async function python<T>(args: string[]): Promise<T> {
  const { stdout } = await run("python3", ["-B", "-m", ...args], { cwd: repo, timeout: 4 * 60 * 1000, maxBuffer: 1024 * 1024 })
  const lines = stdout.trim().split("\n")
  for (const line of lines.slice(0, -1)) console.log(line)
  return JSON.parse(lines[lines.length - 1]) as T
}

// A batch can take longer to reach Settlement than the devnet's tracker waits, so this waits some times more.
async function settled(tracked: Tracked): Promise<ReceiptResult> {
  await tracked.at("pending")
  for (let left = 5; ; left -= 1) {
    try {
      return await tracked.at("latest")
    } catch (e) {
      if (left === 0 || !(e instanceof Error && / receipt at latest: timed out after \d+ s$/.test(e.message))) throw e
      console.log(`${e.message}; waiting once more`)
    }
  }
}

async function lightVault(ctx: Ctx) {
  assert.equal(CHAIN_ID, 69)
  assert.equal(DOMAIN_ID, 1)
  const api = ctx.zenon.embedded.settlement
  const stranger = keyPair("admin")
  const relayer = KeyStore.fromMnemonic(MNEMONIC).getKeyPair(RELAYER_ACCOUNT)
  await sendAndWait(stranger, ctx.zenon.embedded.plasma.fuse(relayer.address, FUSE_QSR))

  const wasm = await readFile(`${artifact}.wasm`)
  const iface = parseInterface(JSON.parse(await readFile(`${artifact}.interface.json`, "utf8")))
  const payload = prepareDeploy(wasm, IMMUTABLE_METADATA, iface, {
    interfaceEncodings: ctx.contracts.interfaceEncodings, maxChunkedPayload: RUNTIME_CONFIG.maxChunkedPayload,
  })
  const staged = await stageChunked(ctx, "vault on a light client", payload)
  const deployed = await settled(track(ctx, "vault on a light client", staged.hash, (r) => expectStatus(r, "SUCCESS")))
  const vault = Hash.parse(deployed.receipt.contractId)
  const contract = vault.toString()
  await settled(await buyStorage(ctx, { contractId: vault }, STORAGE))
  // The funding commits to the contract's ID, which follows from the deployer, its input and the chain ID.
  const chainId = (await ctx.gateway.chainInfo(DOMAIN_ID)).unverified.chain_id
  assert.ok(chainId !== null && /^[0-9a-f]{64}$/.test(chainId))
  assert.equal(contractId(user.address, deployed.globalInputIndex, Hash.parse(chainId)).toString(), contract)

  const calls: CallRecord[] = []
  const call = async (
    caller: KeyPair, method: string, args: Args,
    expected: { deposit?: bigint; abortCode?: number; returnData?: string; outbox?: number } = {},
  ): Promise<ReceiptResult> => {
    const data = prepareCall(iface, method, args)
    const tx = expected.deposit === undefined
      ? api.callL2(DOMAIN_ID, vault, INPUT_GAS, data)
      : api.callL2(DOMAIN_ID, vault, INPUT_GAS, data, ZNN_ZTS, expected.deposit)
    const { hash } = await send(caller, tx)
    const code = expected.abortCode ?? 0
    const receipt = await settled(track(ctx, code === 0 ? method : `${method}, expected code ${code}`, hash, (r) => {
      expectStatus(r, code === 0 ? "SUCCESS" : "REVERT")
      assert.equal(r.receipt.contractId, contract)
      assert.equal(r.receipt.abortCode, code)
      if (expected.returnData !== undefined) assert.equal(r.returnData, expected.returnData)
      assert.equal(r.outbox.length, expected.outbox ?? 0)
    }))
    const record: CallRecord = {
      method, caller: caller.address.toString(), payloadBytes: data.length, status: receipt.receipt.status,
      abortCode: receipt.receipt.abortCode, gasUsed: Number(receipt.receipt.gasUsed),
      globalInputIndex: Number(receipt.globalInputIndex), batchId: Number(receipt.batchId), sendHash: hash.toString(),
    }
    calls.push(record)
    console.log("LIGHT_VAULT_CALL", JSON.stringify(record))
    return receipt
  }

  // The client's values, proven against the root of one batch that Settlement holds.
  const open = async () => {
    let at: Tag = "latest"
    return async (key: string): Promise<string | null> => {
      // The gateway and the node can be a batch apart, which passes.
      const read = await retried(() => ctx.contracts.storage(contract, key, at))
      const { value } = verified(read, 1)
      assert.ok(!("unverified" in read))
      at = read.batchId
      return value
    }
  }
  const HEAD = hex(Buffer.from("head"))
  const level = (height: number) => {
    const key = Buffer.from("level/0000")
    key.writeUInt32BE(height, 6)
    return hex(key)
  }
  const head = async () => {
    const value = await (await open())(HEAD)
    assert.ok(value !== null, "The vault holds no client")
    const bytes = Buffer.from(value, "hex")
    return {
      root: bytes.readUInt32BE(32), tip: bytes.readUInt32BE(152), tipHash: hex(bytes.subarray(120, 152)),
      clock: bytes.readBigUInt64BE(240), last: bytes.readBigUInt64BE(248),
    }
  }

  const bitcoin = await startBitcoin()
  const node = ["--rpc-port", String(bitcoin.port), "--cookie", bitcoin.cookie]
  const mine = async <T>(stage: "main" | "fork") => await python<T>([
    "tests.regtest_vault_spv_core", stage, ...node, "--chain-id", chainId, "--depositor", hex(user.address.getBytes()),
    "--contract-id", contract,
  ])
  const prove = async (txid: string, ...flags: string[]) => {
    const { root } = await head()
    return await python<{ height: number; evidence: string }>([
      "vault_evidence.light_relayer", ...node, "prove", "--txid", txid, "--root", String(root), "--kept", String(KEPT), ...flags,
    ])
  }
  // The relayer's process, what it has printed, and the alerts that its command has written down.
  const files = join(work, "light-relayer")
  await mkdir(files, { mode: 0o700 })
  const file = async (name: string, content: string) => {
    const path = join(files, name)
    await writeFile(path, content, { flag: "wx", mode: 0o600 })
    return path
  }
  const password = randomBytes(24).toString("hex")
  const alerts = await file("alerts.log", "")
  const keys = {
    file: await file("key.json", JSON.stringify(await new KeyFile(password).encrypt(KeyStore.fromMnemonic(MNEMONIC)))),
    passwordFile: await file("password", password),
  }
  const common = {
    zenon: { node: NODE_URL, gateway: GATEWAY_URL, chainId: CHAIN_ID, domainId: DOMAIN_ID },
    vault: { contract, interface: `${artifact}.interface.json` },
    repository: repo, bitcoin: { rpcPort: bitcoin.port, cookie: bitcoin.cookie }, plasmaLimit: INPUT_GAS.toString(),
  }
  // The first of its Bitcoin nodes does not answer, so the relayer follows the second one and says so to its operator.
  const config = await file("relayer.json", JSON.stringify({
    ...common, bitcoin: [{ ...common.bitcoin, rpcPort: 1 }, common.bitcoin],
    key: { ...keys, index: RELAYER_ACCOUNT, address: relayer.address.toString() }, ...RELAYER,
    budget: { gasPerDay: RELAYER_GAS_PER_DAY, state: join(files, "budget.json") },
    alert: ["sh", "-c", 'cat >> "$1"', "sh", alerts],
  } satisfies LightServiceConfig))
  const relayed: ProgramCall[] = []
  const rounds: LightRound[] = []
  const startRelayer = () => {
    const child = spawn(process.execPath, ["--import", "tsx", "flows/light-relayer-service.ts", config], {
      stdio: ["ignore", "pipe", "inherit"],
    })
    const ended = new Promise<[number | null, NodeJS.Signals | null]>((resolve, reject) => {
      child.once("error", reject)
      child.once("close", (code, signal) => resolve([code, signal]))
    })
    ended.catch(() => undefined)
    createInterface({ input: child.stdout }).on("line", (line) => {
      console.log(line)
      const { groups } = /^LIGHT_RELAYER_(?<kind>CALL|ROUND) (?<body>.*)$/.exec(line) ?? {}
      if (groups?.kind === "CALL") relayed.push(JSON.parse(groups.body) as ProgramCall)
      if (groups?.kind === "ROUND") rounds.push(JSON.parse(groups.body) as LightRound)
    })
    return { end: async (signal: NodeJS.Signals) => { child.kill(signal); return await ended } }
  }
  // Runs one of the depositor's programs until it ends.
  const ownerConfig = {
    ...common, key: { ...keys, index: ACCOUNTS.user, address: user.address.toString() }, ...OWNER,
  } satisfies LightOwnerConfig
  const owned: ProgramCall[] = []
  const runOwner = async (program: "deposit" | "refund", name: string, own: LightDepositConfig | LightRefundConfig) => {
    const child = spawn(process.execPath, ["--import", "tsx", `flows/light-${program}.ts`, await file(name, JSON.stringify(own))], {
      stdio: ["ignore", "pipe", "inherit"],
    })
    const ended = new Promise<number | null>((resolve, reject) => {
      child.once("error", reject)
      child.once("close", resolve)
    })
    const made: ProgramCall[] = []
    const steps: string[] = []
    let payment: { outputs: Record<string, string>[] } | undefined
    for await (const line of createInterface({ input: child.stdout })) {
      console.log(line)
      const { groups } = /^LIGHT_(?:DEPOSIT|REFUND)_(?<kind>CALL|STEP|PAYMENT) (?<body>.*)$/.exec(line) ?? {}
      if (groups?.kind === "CALL") made.push(JSON.parse(groups.body) as ProgramCall)
      if (groups?.kind === "STEP") steps.push((JSON.parse(groups.body) as { step: string }).step)
      if (groups?.kind === "PAYMENT") payment = JSON.parse(groups.body) as typeof payment
    }
    owned.push(...made)
    // It says why it waits, and then what it does.
    return { ended: await ended, made, steps: steps.filter((step) => step !== "wait"), payment }
  }
  const waitForTip = async (tip: number) => await waitFor(`the client to reach block ${tip}`, 60 * 60_000, async () => {
    const value = await (await open())(HEAD)
    return value !== null && Buffer.from(value, "hex").readUInt32BE(152) === tip ? true : undefined
  })
  let running: ReturnType<typeof startRelayer> | undefined
  try {
    const main = await mine<MainBranch>("main")
    assert.equal(main.tip, 114)
    running = startRelayer()
    await waitForTip(main.tip)

    // The depositor's program says what to pay, and hands the deposit over once the client has settled that.
    const depositing: LightDepositConfig = {
      ...ownerConfig, vault: { ...ownerConfig.vault, codeHash: hex(sha3(wasm)) }, network: "devnet",
      deposit: {
        asset: "ZNN", amount: main.payoutSats, recipient: main.recipient, refundKey: main.refundKey, cooperativeKey: main.cooperativeKey,
      },
    }
    const asked = await runOwner("deposit", "payment.json", depositing)
    assert.deepEqual([asked.ended, asked.steps, asked.made], [0, ["pay"], []])
    const [output, data] = asked.payment?.outputs ?? []
    assert.deepEqual([Object.values(output ?? {}), data], [[(main.payoutSats / 1e8).toFixed(8)], { data: main.commitment }])
    const paying = { ...depositing, deposit: { ...depositing.deposit, txid: main.fundingTxidRpc } }
    const handedOver = await runOwner("deposit", "deposit.json", paying)
    assert.deepEqual([handedOver.ended, handedOver.steps], [0, ["register", "registered"]])
    assert.deepEqual(handedOver.made.map(({ method, status }) => [method, status]), [["register", "SUCCESS"]])

    const funding = await prove(main.fundingTxidRpc)
    const register: Args = [
      BigInt(main.fundingVout), user.address.toString(), Buffer.from(main.recipient, "hex"), Buffer.from(main.outputKey, "hex"),
      Buffer.from(main.refundKey, "hex"), Buffer.from(funding.evidence, "hex"),
    ]
    const deposit = BigInt(main.payoutSats)
    // Another account cannot use the funding, and neither can the depositor again. Both get their deposits back.
    await call(stranger, "register", register, { deposit, abortCode: 8, outbox: 1 })
    await call(user, "register", register, { deposit, abortCode: REGISTERED, outbox: 1 })
    // Blocks that the client has already only keep its clock running, so a second relayer does no harm. The evidence starts
    // with a height, a count and the funding's header.
    const header = Buffer.from(funding.evidence, "hex").subarray(6, 86)
    const record = Buffer.concat([header.subarray(0, 4), header.subarray(36, 72), header.subarray(76)])
    await call(stranger, "relay", [BigInt(funding.height - 1), header.subarray(4, 36), record])
    const outpoint: Args = [Buffer.from(main.fundingTxid, "hex"), BigInt(main.fundingVout)]
    const authorize: Args = [...outpoint, ZNN_ASSET.getBytes(), deposit, Buffer.from(main.recipient, "hex")]
    await call(user, "authorize", authorize)
    await call(user, "authorize", authorize, { abortCode: CLOSED })

    const old = await prove(main.refundTxidRpc, "--witness")
    assert.equal(old.height, main.refundHeight)
    // The relayer keeps nothing that it could not read again but its budget.
    assert.deepEqual(await running.end("SIGKILL"), [null, "SIGKILL"])
    const fork = await mine<{ tip: number }>("fork")
    assert.equal(fork.tip, 120)
    // Settlement's administrator pauses the domain before the relayer is back. The relayer tells its operator, keeps the
    // whole answer to the branch back, and sends it once the pause is over.
    const setPause = (active: boolean) =>
      send(keyPair("admin"), api.pause(DOMAIN_ID, false, settlement.PauseScope.PAUSE_SUBMIT, active))
    await setPause(true)
    const before = rounds.length
    const answers = () => rounds.slice(before).filter(({ kind }) => kind === "answer")
    running = startRelayer()
    await waitFor("the relayer to wait for the end of the pause", 600_000, async () => answers().length >= 3 ? true : undefined)
    await setPause(false)
    await waitForTip(fork.tip)
    assert.deepEqual(answers().slice(0, 3).map(({ blocks }) => blocks?.[0]), Array(3).fill(main.refundHeight))
    const refunding = await prove(main.refundTxidRpc, "--witness")
    assert.equal(refunding.height, main.refundHeight + 1)
    const refund = (evidence: string): Args => [...outpoint, Buffer.from(evidence, "hex")]
    await call(user, "refund", refund(old.evidence), { abortCode: BITCOIN_EVIDENCE, returnData: BLOCK_NOT_IN_CHAIN })
    await call(user, "refund", refund(refunding.evidence), { abortCode: TOO_EARLY })

    const address = user.address.toString()
    const unreceived = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(user.address)
    const existing = new Set(unreceived.list.map((block) => block.hash.toString()))
    // The depositor's program waits for the delay, and proves the refund wherever the root is by then.
    const got = await runOwner("refund", "refund.json", {
      ...ownerConfig, deposit: { txid: main.fundingTxidRpc, refunds: [main.refundTxidRpc] },
    })
    assert.deepEqual([got.ended, got.steps], [0, ["refund", "refunded"]])
    assert.deepEqual(got.made.map(({ method, status }) => [method, status]), [["refund", "SUCCESS"]])
    // The program has waited until Settlement held the call's batch.
    const { sendHash } = got.made[0]
    const paid = (await ctx.gateway.getReceipt(sendHash)).unverified
    assert.ok(paid.tag !== "pending" && await ctx.gateway.verifyReceipt(sendHash, paid))
    expectStatus(paid, "SUCCESS")
    assert.equal(paid.outbox.length, 1)
    const item = paid.outbox[0]
    assert.deepEqual([item.kind, item.sourceContract, item.recipient, item.assetId, item.amount],
      ["L1_WITHDRAWAL", contract, address, ZNN_ASSET.toString(), String(main.payoutSats)])
    const { evidence } = await prove(main.refundTxidRpc, "--witness")
    await call(user, "refund", refund(evidence), { abortCode: CLOSED })

    const from = api.releaseWithdrawals(DOMAIN_ID).toAddress.toString()
    const releasedBefore = await relay(ctx, "deposit paid back by a light client", item.outboxId)
    await release(ctx, "deposit paid back by a light client", item.outboxId, deposit, releasedBefore)
    const returned = await waitFor("the exact L1 refund send", 180_000, async () => {
      const blocks = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(user.address)
      const matches = blocks.list.filter((block) => !existing.has(block.hash.toString()) &&
        block.address.toString() === from && block.tokenStandard.toString() === ZNN_ZTS.toString() &&
        BigInt(block.amount.toString()) === deposit)
      assert.ok(matches.length <= 1, "Multiple L1 sends matched the refund")
      return matches[0]
    })
    const received = await ctx.zenon.prepareBlock(AccountBlockTemplate.receive(returned.hash), user)
    await ctx.zenon.ledger.publishRawTransaction(received)
    await waitFor("the confirmed L1 refund receive", 180_000, async () =>
      (await ctx.zenon.ledger.getAccountBlockByHash(received.hash))?.confirmationDetail ?? undefined)

    assert.deepEqual(await running.end("SIGTERM"), [0, null])
    running = undefined
    // A read can fail for a moment while the gateway and the node are some batches apart. Nothing else went wrong.
    const raised = (await readFile(alerts, "utf8")).split("\n").filter((line) => line !== "").map((line) => JSON.parse(line) as Alert)
    assert.deepEqual([...new Set(raised.map(({ key }) => key))].filter((key) => key !== "failed"), ["node-1-failed", "paused"])
    const states = (alert: string) => raised.filter(({ key }) => key === alert).map(({ state }) => state)
    // The relayer's second process says it again, and it stays so.
    assert.deepEqual(states("node-1-failed"), ["raised", "raised"])
    assert.deepEqual(states("paused"), ["raised", "cleared"])
    assert.ok(relayed.every(({ status }) => status === "SUCCESS"))
    // The root follows, and of the blocks that it has passed every eighth keeps its hash.
    const last = await head()
    const read = await open()
    assert.ok(last.root >= 90, `The root is at ${last.root} only`)
    const kept = last.root - last.root % KEPT
    assert.equal((await read(level(kept)))?.length, 64)
    assert.equal(await read(level(kept - 1)), null)
    const most = Math.max(...[...calls, ...owned, ...relayed].map(({ gasUsed }) => gasUsed))
    const receipt = {
      schema: "zenon-btc-vault/light-vault-devnet/v2", contract, codeHash: hex(sha3(wasm)), wasmBytes: wasm.length, chainId,
      bitcoinCore: bitcoin.version, inputGas: Number(INPUT_GAS), dearestCall: most,
      // A piece that waited for the end of the pause counts once.
      answers: new Set(answers().map(({ blocks }) => blocks?.[0])).size,
      root: last.root, tip: last.tip, clock: last.clock.toString(),
      refund: { height: refunding.height, sendHash: returned.hash.toString(), receiveHash: received.hash.toString() },
      calls, owned, relayed,
    }
    await writeFile(join(work, "light-vault-devnet.json"), `${JSON.stringify(receipt, null, 2)}\n`)
    console.log("LIGHT_VAULT_DEVNET", JSON.stringify({ ...receipt, calls: calls.length, owned: owned.length, relayed: relayed.length }))
  } finally {
    await running?.end("SIGKILL")
    bitcoin.stop()
  }
}

flow("light-vault-devnet", lightVault)
