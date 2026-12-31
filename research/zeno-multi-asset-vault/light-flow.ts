// What the runs of the vault on a light client on an isolated devnet share: the contract and its calls, the client's
// values as Settlement's batches prove them, the relayer as the service that the contract's page installs, the programs of
// whoever deploys the vault and of the depositor, each as a process of its own, and the way of a deposit that comes back.
// light-devnet.ts mines its own Bitcoin blocks, and light-signet.ts follows the public Signet.
import assert from "node:assert/strict"
import { execFile, spawn } from "node:child_process"
import { randomBytes } from "node:crypto"
import { mkdir, readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { createInterface } from "node:readline"
import { setTimeout as sleep } from "node:timers/promises"
import { promisify } from "node:util"
import { parseInterface, prepareCall, sha3, type ReceiptResult, type Tag } from "zeno-client"
import { AccountBlockTemplate, Address, Hash, KeyFile, KeyStore, settlement, ZNN_ZTS, type KeyPair } from "znn-typescript-sdk"
import {
  ACCOUNTS, CHAIN_ID, DOMAIN_ID, FUSE_QSR, GATEWAY_URL, MNEMONIC, NODE_WS_URL, keyPair, publishBlock, sendAndWait, waitFor,
} from "../src/devnet.js"
import {
  ONE_ZNN, ZNN_ASSET, expectStatus, send, track, user, verified, type Ctx, type Tracked,
} from "./lib.js"
import type { LightDeployConfig } from "./light-deploy.js"
import type { LightDepositConfig } from "./light-deposit.js"
import { openLink } from "./light-link.js"
import { HEAD_KEY, TOKENS, type LightOwnerConfig } from "./light-owner.js"
import type { LightRefundConfig } from "./light-refund.js"
import type { LightReleaseConfig } from "./light-release.js"
import type { LightStatusConfig } from "./light-status.js"
import type { LightRound } from "./light-relayer.js"
import type { LightServiceConfig } from "./light-relayer-service.js"
import { readRules } from "./light-rules.js"
import { installRelayer, python } from "./light-service.js"
import { retried, type CallRecord as ProgramCall, type KeyConfig, type NodeConfig } from "./spv-client.js"

export { python }

// What an input gets on a domain with validity proofs.
export const INPUT_GAS = 2_000_000n
// What the account that deploys the vault gets, enough for the module and the storage of every run, and how many payments
// of dust beside it, more than the node lists on a page.
const FUNDS = 20n * ONE_ZNN
const DUST = 60

export type Args = Parameters<typeof prepareCall>[2]

export interface FlowConfig {
  // The module without its ending, the directory for the run's files, and the checkout of the repository.
  artifact: string
  work: string
  repo: string
  // The contract's storage quota in bytes.
  storage: bigint
  relayer: Pick<LightServiceConfig, "bitcoin" | "intervalMs" | "lagAlert" | "ageAlert" | "margin" | "storageAlert"> & { gasPerDay: number }
  // Whether the relayer's account begins without fused QSR.
  poor?: boolean
  owner: Pick<LightOwnerConfig, "bitcoin" | "intervalMs" | "from">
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

// A payment that vault-receive.ts has taken.
interface Received {
  token: string
  amount: string
  from: string
  sendHash: string
  receiveHash: string
}

const run = promisify(execFile)
export const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

// Asks a Bitcoin node. A node that does not answer throws.
export async function bitcoinRpc<T>({ rpcPort, cookie }: NodeConfig, method: string, ...params: unknown[]): Promise<T> {
  const auth = Buffer.from((await readFile(cookie, "utf8")).trim()).toString("base64")
  const reply = await fetch(`http://127.0.0.1:${rpcPort}/`, {
    method: "POST",
    headers: { Authorization: `Basic ${auth}`, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  })
  if (!reply.ok) throw new Error(`Bitcoin Core answers ${method} with ${reply.status}`)
  return ((await reply.json()) as { result: T }).result
}

export const bitcoinVersion = async (node: NodeConfig) =>
  (await bitcoinRpc<{ subversion: string }>(node, "getnetworkinfo")).subversion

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

export type Vault = Awaited<ReturnType<typeof openVault>>

// Deploys the contract and returns it with what the runs do with it.
export async function openVault(ctx: Ctx, { artifact, work, repo, storage, relayer: watch, poor = false, owner }: FlowConfig) {
  assert.equal(CHAIN_ID, 69)
  assert.equal(DOMAIN_ID, 1)
  const api = ctx.zenon.embedded.settlement
  const relayed: ProgramCall[] = []
  const rounds: LightRound[] = []
  const relayer = await installRelayer(repo, artifact, (line) => {
    console.log(line)
    const { groups } = /^LIGHT_RELAYER_(?<kind>CALL|ROUND) (?<body>.*)$/.exec(line) ?? {}
    if (groups?.kind === "CALL") relayed.push(JSON.parse(groups.body) as ProgramCall)
    if (groups?.kind === "ROUND") rounds.push(JSON.parse(groups.body) as LightRound)
  })
  const fuse = async (address: Address) => { await sendAndWait(keyPair("admin"), ctx.zenon.embedded.plasma.fuse(address, FUSE_QSR)) }
  if (!poor) await fuse(Address.parse(relayer.address))

  // The files of the owner's programs.
  const files = join(work, "light-owner")
  await mkdir(files, { mode: 0o700 })
  const file = async (name: string, content: string) => {
    const path = join(files, name)
    await writeFile(path, content, { flag: "wx", mode: 0o600 })
    return path
  }
  // Runs a program that ends by itself, or is killed once it says `killAt`, and prints what it says. `said` gives what
  // follows each of its markers. `hear` gets all that it has said so far, whenever it says more.
  const tool = async (
    name: string, args: string[], { input = "", killAt, hear }: { input?: string; killAt?: string; hear?: (heard: string) => void } = {},
  ) => {
    const running = run(process.execPath, ["--import", "tsx", `flows/${name}.ts`, ...args])
    running.child.stdin?.end(input)
    let heard = ""
    running.child.stdout?.on("data", (text: string) => {
      heard += text
      hear?.(heard)
      if (killAt !== undefined && heard.includes(killAt)) running.child.kill("SIGKILL")
    })
    const { stdout } = await running.catch((error: Error & { signal?: string; stdout: string }) => {
      if (killAt === undefined || error.signal !== "SIGKILL") throw error
      return error
    })
    console.log(stdout.trim())
    return <Said>(marker: string) => stdout.split("\n").filter((line) => line.startsWith(`${marker} `))
      .map((line) => JSON.parse(line.slice(marker.length)) as Said)
  }
  // Runs a program whose clock is eleven minutes ahead. So the node's newest Momentum is that old for it, as with a node
  // that still catches up with its network, and it has to say so and end. `reason` is a pattern.
  const late = async (name: string, marker: string, args: string[], reason = "The Zenon node has seen no Momentum for 1\\d minutes") => {
    const ahead = `data:text/javascript,${encodeURIComponent("const { now } = Date; Date.now = () => now() + 660_000")}`
    const ended = await run(process.execPath, ["--import", ahead, "--import", "tsx", `flows/${name}.ts`, ...args])
      .then(({ stdout }) => ({ stdout, code: 0 }), (error: { stdout: string; code: number }) => error)
    console.log(ended.stdout.trim())
    assert.equal(ended.code, 1)
    assert.match(ended.stdout, new RegExp(`^${marker}_FAILED ${reason}`, "m"))
  }
  // Takes the ZNN that waits for the account of a program's configuration.
  const receive = async (configuration: string) => {
    const said = await tool("vault-receive", [configuration])
    const [holds] = said<{ address: string; ZNN: string; QSR: string; left: number }>("VAULT_HOLDS")
    return { holds, received: said<Received>("VAULT_RECEIVED") }
  }
  // The hash of an account's first block, for which it has to have done proof of work.
  const proved = async (what: string, account: string, since: number) => {
    const { list: [block] } = await ctx.zenon.ledger.getAccountBlocksByHeight(Address.parse(account), 1, 1)
    assert.ok(block?.confirmationDetail !== undefined && block.difficulty > 0, `The account did no proof of work for ${what}`)
    const seconds = Math.round(block.confirmationDetail.momentumTimestamp - since / 1_000)
    console.log(`ok a Momentum had ${what} ${seconds} s after the program's start, with a difficulty of ${block.difficulty}`)
    return block.hash.toString()
  }
  const password = randomBytes(24).toString("hex")
  const key = {
    file: await file("key.json", JSON.stringify(await new KeyFile(password).encrypt(KeyStore.fromMnemonic(MNEMONIC)))),
    passwordFile: await file("password", password), index: ACCOUNTS.user, address: user.address.toString(),
  }
  // The programs reach the node by WebSocket, as the vault's page shows it, and over links that a run can cut.
  const links = { relayer: await openLink(NODE_WS_URL), owner: await openLink(NODE_WS_URL) }
  const zenon = { node: links.owner.url, gateway: GATEWAY_URL, chainId: CHAIN_ID, domainId: DOMAIN_ID }

  const wasm = await readFile(`${artifact}.wasm`)
  const iface = parseInterface(JSON.parse(await readFile(`${artifact}.interface.json`, "utf8")))
  const codeHash = hex(sha3(wasm))
  const rules = await readRules(`${artifact}.rules.json`, codeHash)
  // Whoever deploys the vault has a new account, as the page has it. Somebody sends it ZNN, which it has to receive. Many
  // other payments are too small to be worth a block. No QSR is fused for it yet, so it does proof of work for that block.
  const deployer: KeyConfig = {
    file: join(files, "deployer.key.json"), passwordFile: await file("deployer.password", password), index: 0, address: "",
  }
  const [made] = (await tool("vault-key", [deployer.file], { input: password }))<{ address: string }>("VAULT_KEY")
  deployer.address = made?.address ?? ""
  const newcomer = Address.parse(deployer.address)
  for (const amount of [FUNDS, ...Array<bigint>(DUST).fill(1n)]) {
    await publishBlock(user, AccountBlockTemplate.send(newcomer, ZNN_ZTS, amount))
  }
  await waitFor("all payments to wait for the new account", 180_000, async () =>
    (await ctx.zenon.ledger.getUnreceivedBlocksByAddress(newcomer)).count > DUST ? true : undefined)

  // The program deploys the module, and brings the contract's storage quota up to `bytes`, or does only that.
  const deployment = async (name: string, owner: KeyConfig, bytes: bigint, contract?: string) => await file(name, JSON.stringify({
    zenon, key: owner, network: "devnet", plasmaLimit: INPUT_GAS.toString(), storage: Number(bytes),
    vault: { module: `${artifact}.wasm`, interface: `${artifact}.interface.json`, codeHash, ...(contract !== undefined && { contract }) },
  } satisfies LightDeployConfig))
  const runDeploy = async (configuration: string, killAt?: string) => {
    const said = await tool("light-deploy", [configuration], killAt === undefined ? {} : { killAt: `"what":"${killAt}"` })
    const [deployed] = said<{ contract: string }>("LIGHT_DEPLOY_CONTRACT")
    const [stored] = said<{ purchased: number }>("LIGHT_DEPLOY_STORAGE")
    const sent = said<{ what: string; sendHash: string }>("LIGHT_DEPLOY_SENT")
    return { deployed: deployed?.contract, purchased: stored?.purchased, sent: sent.map(({ what, sendHash }) => `${what} ${sendHash}`) }
  }
  // Half of the storage comes with the deployment, and somebody else adds the rest.
  const first = await deployment("deploy.json", deployer, storage / 2n)
  await late("vault-receive", "VAULT_RECEIVE", [first])
  await late("light-deploy", "LIGHT_DEPLOY", ["--costs", first])
  const from = Date.now()
  const { holds, received } = await receive(first)
  await proved("the new account's receive", deployer.address, from)
  assert.deepEqual(holds, { address: deployer.address, ZNN: FUNDS.toString(), QSR: "0", left: DUST })
  assert.deepEqual(received.map(({ token, amount, from }) => [token, amount, from]), [["ZNN", FUNDS.toString(), user.address.toString()]])
  await fuse(newcomer)
  // The program is killed as soon as its deployment is out, and again once its purchase is. Started anew it finds the
  // deployment and what it has bought, and makes neither a second time.
  const stopped = [await runDeploy(first, "deployment"), await runDeploy(first, "purchase")]
  const { deployed: contract, purchased, sent } = await runDeploy(first)
  assert.ok(contract !== undefined && purchased === Number(storage / 2n))
  assert.deepEqual(stopped.map((each) => each.purchased), [undefined, undefined])
  assert.equal(stopped[1]?.deployed, contract)
  assert.equal(stopped[1]?.sent.length, 2)
  assert.deepEqual([stopped[0]?.sent, stopped[1]?.sent.slice(0, 1)], [sent, sent])
  assert.equal(sent.length, 1)
  const topped = await runDeploy(await deployment("storage.json", key, storage, contract))
  assert.deepEqual([topped.deployed, topped.purchased, topped.sent.length], [undefined, Number(storage), 1])
  const vault = Hash.parse(contract)
  const chainId = (await ctx.gateway.chainInfo(DOMAIN_ID)).unverified.chain_id
  assert.ok(chainId !== null && /^[0-9a-f]{64}$/.test(chainId))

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
  // What the client says of itself, or undefined before the first call has put it into the contract.
  const peek = async () => {
    const value = await (await open())(HEAD_KEY)
    if (value === null) return undefined
    const bytes = Buffer.from(value, "hex")
    return {
      root: bytes.readUInt32BE(32), tip: bytes.readUInt32BE(152), tipHash: hex(bytes.subarray(120, 152)),
      clock: bytes.readBigUInt64BE(240), last: bytes.readBigUInt64BE(248), room: bytes.readUInt32BE(bytes.length - 4),
    }
  }
  const head = async () => {
    const found = await peek()
    assert.ok(found !== undefined, "The vault holds no client")
    return found
  }

  // The vault takes a deposit once it has room for so many blocks to come, which the relayer makes when no block waits.
  const roomFor = async (blocks: number) => await waitFor(`room for ${blocks} blocks`, 60 * 60_000, async () =>
    ((await peek())?.room ?? 0) >= 208 * blocks ? true : undefined)

  const common = {
    zenon, vault: { contract, interface: `${artifact}.interface.json`, rules: `${artifact}.rules.json` }, repository: repo,
    plasmaLimit: INPUT_GAS.toString(),
  }
  // The page's configuration, but for what this run has otherwise.
  const { gasPerDay, ...watched } = watch
  await relayer.configure((shown) => ({
    ...shown, ...watched, zenon: { ...common.zenon, node: links.relayer.url }, plasmaLimit: common.plasmaLimit,
    vault: { ...shown.vault, contract },
    key: { ...shown.key, address: relayer.address }, budget: { ...shown.budget, gasPerDay },
    // Regtest's blocks have old times.
    ageAlert: watch.ageAlert,
  }))

  // Runs one of the depositor's programs, or that of whoever releases the bitcoin, until it ends.
  const owned: ProgramCall[] = []
  // `seen` hears of each step, and can kill the program.
  const runOwner = async (
    program: "deposit" | "refund" | "release", name: string, own: LightDepositConfig | LightRefundConfig | LightReleaseConfig,
    seen?: Seen,
  ) => {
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
    let payout: { txid: string; vout: number; height: number; sats: number; script: string; address: string; before: number } | undefined
    for await (const line of createInterface({ input: child.stdout })) {
      console.log(line)
      const { groups } = /^LIGHT_(?:DEPOSIT|REFUND|RELEASE)_(?<kind>CALL|STEP|PAYMENT|PAYOUT) (?<body>.*)$/.exec(line) ?? {}
      if (groups?.kind === "CALL") made.push(JSON.parse(groups.body) as ProgramCall)
      if (groups?.kind === "STEP") {
        const told = JSON.parse(groups.body) as Told
        steps.push(told.step)
        seen?.(told, () => { child.kill("SIGKILL") })
      }
      if (groups?.kind === "PAYMENT") payment = JSON.parse(groups.body) as typeof payment
      if (groups?.kind === "PAYOUT") payout = JSON.parse(groups.body) as typeof payout
    }
    owned.push(...made)
    // It says why it waits, and then what it does.
    return { ended: await ended, made, steps: steps.filter((step) => step !== "wait"), payment, payout }
  }
  const own = { ...common, key, ...owner }
  const runDeposit = async (
    name: string, deposit: LightDepositConfig["deposit"], seen?: Seen,
    more: Partial<Pick<LightDepositConfig, "knownChange" | "zenon">> = {},
  ) => await runOwner("deposit", name, { ...own, vault: { ...own.vault, codeHash }, network: "devnet", deposit, ...more }, seen)
  const runRefund = async (name: string, deposit: LightRefundConfig["deposit"]) => await runOwner("refund", name, {
    ...own, deposit,
  })
  // The release's program has a node and no key.
  const runRelease = async (name: string, deposit: Omit<LightReleaseConfig["deposit"], "owner">, blocks: number, age?: number) =>
    await runOwner("release", name, {
      zenon: common.zenon, vault: { ...common.vault, codeHash }, network: "devnet", repository: repo,
      bitcoin: owner.bitcoin, from: owner.from ?? 0, intervalMs: owner.intervalMs,
      deposit: { ...deposit, owner: user.address.toString() }, blocks, deep: 12, ...(age === undefined ? {} : { age }),
    })

  // How the vault stands for somebody outside who has a node and no key.
  const status = async (name: string, limits: LightStatusConfig["limits"], txid?: string) => {
    const path = await file(name, JSON.stringify({
      zenon: common.zenon, vault: { contract, interface: common.vault.interface, codeHash }, repository: repo,
      bitcoin: owner.bitcoin, limits,
      ...(txid === undefined ? {} : { txid }),
    } satisfies LightStatusConfig))
    const { stdout, code } = await run(process.execPath, ["--import", "tsx", "flows/light-status.ts", path])
      .then(({ stdout }) => ({ stdout, code: 0 }), (error: { stdout: string; code: number }) => error)
    console.log(stdout.trim())
    const line = stdout.split("\n").find((each) => each.startsWith("LIGHT_STATUS {")) ?? "LIGHT_STATUS {}"
    const seen = JSON.parse(line.slice("LIGHT_STATUS ".length)) as {
      deposit?: string | null; findings?: Record<string, string>; mostPaid?: Record<string, string>
    }
    // What a batch may pay out of each coin, as Settlement has it.
    for (const [coin, token] of Object.entries(TOKENS)) {
      const asset = await api.getAssetInfo(DOMAIN_ID, settlement.assetIdFromZts(token))
      assert.equal(seen.mostPaid?.[coin], String(asset?.maxBatchWithdrawal ?? 0n), coin)
    }
    return { ended: code, deposit: seen.deposit, findings: Object.keys(seen.findings ?? {}) }
  }

  // Lets the depositor's program get the deposit back, and brings it to the depositor's account on L1 with another program,
  // which relays and releases it unless an executor comes first. If Settlement pays nothing out at first, `paused` runs once
  // the program says so. The coinbase of the refund's block goes first in so many `pieces`, if it is long.
  const paidBack = async (deposit: LightRefundConfig["deposit"], amount: bigint, paused?: () => Promise<void>, pieces = 0) => {
    const address = user.address.toString()
    const unreceived = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(user.address)
    const existing = new Set(unreceived.list.map((block) => block.hash.toString()))
    const got = await runRefund("refund.json", deposit)
    const methods = [...Array<string>(pieces).fill("coinbase"), "refund"]
    assert.deepEqual([got.ended, got.steps], [0, [...methods, "refunded"]])
    assert.deepEqual(got.made.map(({ method, status }) => [method, status]), methods.map((method) => [method, "SUCCESS"]))
    // The program has waited until Settlement held the call's batch.
    const { sendHash } = got.made[pieces]
    const paid = (await ctx.gateway.getReceipt(sendHash)).unverified
    assert.ok(paid.tag !== "pending" && await ctx.gateway.verifyReceipt(sendHash, paid))
    expectStatus(paid, "SUCCESS")
    assert.equal(paid.outbox.length, 1)
    const item = paid.outbox[0]
    assert.deepEqual([item.kind, item.sourceContract, item.recipient, item.assetId, item.amount],
      ["L1_WITHDRAWAL", contract, address, ZNN_ASSET.toString(), amount.toString()])

    const from = api.releaseWithdrawals(DOMAIN_ID).toAddress.toString()
    let waited: Promise<void> | undefined
    const brought = await tool("vault-withdraw", [join(files, "refund.json")], {
      hear: (heard) => { if (heard.includes("Settlement pays nothing out until Momentum ")) waited ??= paused?.() },
    })
    await waited
    const sent = brought<{ what: string; id: string | null; sendHash: string }>("VAULT_WITHDRAW_SENT")
    assert.equal(waited === undefined, paused === undefined)
    // Without an executor the program has done both itself.
    if (paused !== undefined) assert.deepEqual(sent.map(({ what, id }) => [what, id]), [["relay", item.outboxId], ["release", null]])
    assert.equal(brought<Told>("VAULT_WITHDRAW_STEP").at(-1)?.step, "done")
    const returned = await waitFor("the exact L1 refund send", 180_000, async () => {
      const blocks = await ctx.zenon.ledger.getUnreceivedBlocksByAddress(user.address)
      const matches = blocks.list.filter((block) => !existing.has(block.hash.toString()) &&
        block.address.toString() === from && block.tokenStandard.toString() === ZNN_ZTS.toString() &&
        BigInt(block.amount.toString()) === amount)
      assert.ok(matches.length <= 1, "Multiple L1 sends matched the refund")
      return matches[0]
    })
    const { received } = await receive(join(files, "refund.json"))
    const taken = received.find((each) => each.sendHash === returned.hash.toString())
    assert.deepEqual([taken?.token, taken?.amount, taken?.from], ["ZNN", amount.toString(), from])
    const block = await ctx.zenon.ledger.getAccountBlockByHash(Hash.parse(taken?.receiveHash ?? ""))
    assert.ok(block?.confirmationDetail !== undefined, "No Momentum holds the refund's receive")
    return {
      outboxId: item.outboxId, brought: sent.map(({ sendHash }) => sendHash), sendHash: taken?.sendHash, receiveHash: taken?.receiveHash,
    }
  }

  // What every run's receipt has.
  const receipt = async () => {
    const { root, tip, clock, room } = await head()
    return {
      contract, codeHash, wasmBytes: wasm.length, chainId, inputGas: Number(INPUT_GAS),
      dearestCall: Math.max(...[...calls, ...owned, ...relayed].map(({ gasUsed }) => gasUsed)),
      root, tip, clock: clock.toString(), room, calls, owned, relayed,
    }
  }
  return {
    contract, chainId, zenon, rules, call, open, peek, head, roomFor, relayer, relayed, rounds, runDeposit, runRelease, status, proved,
    paidBack, receipt, links, receive: async (configuration: string) => await receive(join(files, configuration)),
    late: async (name: string, marker: string, configuration: string, reason?: string) =>
      await late(name, marker, [join(files, configuration)], reason),
  }
}

// The depositor's newest block, and whether the account that it went to has received it.
export async function newestBlock(ctx: Ctx) {
  const { ledger } = ctx.zenon
  const { list: [block] } = await ledger.getAccountBlocksByPage(user.address, 0, 1)
  assert.ok(block !== undefined, "The depositor's account has no block")
  const receive = block.pairedAccountBlock && await ledger.getAccountBlockByHash(block.pairedAccountBlock.hash)
  return { height: Number(block.height), hash: block.hash.toString(), received: Boolean(receive?.confirmationDetail) }
}

const LOOK_MS = 15_000

// Follows the client beside a node on a public network, until `end` tells how many blocks came meanwhile, and how many
// seconds after the node Settlement held each in the client.
export function watchBlocks(title: string, node: NodeConfig, peek: Vault["peek"]) {
  const seen = new Map<number, number>()
  const taken = new Map<number, number>()
  let done = false
  const watch = async () => {
    let [known, tip] = [await bitcoinRpc<number>(node, "getblockcount"), 0]
    while (!done) {
      await sleep(LOOK_MS)
      try {
        const height = await bitcoinRpc<number>(node, "getblockcount")
        for (; known < height; known += 1) seen.set(known + 1, Date.now())
        const client = await peek()
        if (client === undefined) continue
        if (tip !== client.tip) console.log(title, JSON.stringify({ root: client.root, tip: client.tip, node: height }))
        tip = client.tip
        for (const each of seen.keys()) if (each <= tip && !taken.has(each)) taken.set(each, Date.now())
      } catch (error) {
        console.log(`The watch missed a look: ${error instanceof Error ? error.message : String(error)}`)
      }
    }
  }
  const watching = watch()
  watching.catch(() => undefined)
  return {
    end: async () => {
      done = true
      await watching
      const waits = [...taken].map(([height, at]) => Math.round((at - (seen.get(height) ?? at)) / 1_000)).sort((a, b) => a - b)
      return { count: waits.length, medianSeconds: waits[waits.length >> 1] ?? null, mostSeconds: waits.at(-1) ?? null }
    },
  }
}

// A step as an owner's program prints it, and who hears of each.
interface Told {
  step: string
  reason: string
}
type Seen = (told: Told, kill: () => void) => void

type Receipt = Awaited<ReturnType<Vault["receipt"]>>

export async function saveReceipt<Whole extends Receipt>(path: string, title: string, receipt: Whole): Promise<void> {
  await writeFile(path, `${JSON.stringify(receipt, null, 2)}\n`)
  const { calls, owned, relayed } = receipt
  console.log(title, JSON.stringify({ ...receipt, calls: calls.length, owned: owned.length, relayed: relayed.length }))
}
