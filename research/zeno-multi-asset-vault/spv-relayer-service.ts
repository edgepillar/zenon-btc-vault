// The standing relayer as its own process. It reads a JSON configuration,
// signs with its own key from an encrypted Zenon key file, decides with
// `vault_evidence.spv_relayer` from one or more Bitcoin nodes, and runs the
// relayer loop until SIGTERM or SIGINT.
// It keeps its gas budget in a state file across restarts, reads the vault's
// storage quota in each round, and hands each alert, as one line of JSON on
// standard input, to its operator's command, such as
// vault_evidence/spv_alert.py, which posts it to a webhook. An alert that the
// command does not take waits for the next round; it does not fail the round.
// It prints each round, call and alert as one line of JSON after a marker.
// A configuration, key, interface or budget state that it cannot start with
// ends it with exit status 78, so that a supervisor does not restart it
// unchanged; spv-relayer@.service is a systemd template unit for it, with
// one instance, and one account, for each vault. With --check it only checks
// them and opens the key, without connecting to any node.
//
//   tsx spv-relayer-service.ts relayer.json
//   tsx spv-relayer-service.ts --check relayer.json
import { spawn } from "node:child_process"
import { closeSync, fsyncSync, openSync, realpathSync, renameSync, writeFileSync } from "node:fs"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { parseInterface } from "zeno-client"
import { AccountBlockTemplate, settlement, ZNN_ZTS } from "znn-typescript-sdk"
import {
  checkCommon, checkNode, checkpointHeight, ConfigError, EXIT_CONFIG, isInteger, isText, loadKey, message, POLL_MS, retried, run,
  VaultClient, waiting, type KeyConfig, type NodeConfig, type ZenonConfig,
} from "./spv-client.js"
import {
  CALLS_AHEAD, canStandBy, REGTEST, relay, usable, type AccountView, type Alert, type Decision, type GasBudget, type Proposal,
  type RelayerIO, type Round, type VaultParameters, type VaultView,
} from "./spv-relayer.js"

const DAY_MS = 24 * 60 * 60 * 1000
// The longest pause between reads of the vault. The vault's checkpoint delay
// is 30 Momentums, about five minutes at ten seconds each, and an answer to a
// replaced proposal must land within it, so a read must leave most of it.
// The vault's move delay is tighter: 18 Momentums after a finalization, in
// which a relayer facing a tie at the edge of a call must present its chain.
export const MAX_INTERVAL_MS = 120_000
// The least plasma limit, each call's gas budget, that the service accepts
// for a vault that takes `maxHeaders` headers. A header costs about 52,000
// gas, and a finalization that passes seven proposals about 1.2 million
// besides (contract-spv/src/tests.rs).
export const leastPlasmaLimit = (maxHeaders: number) => 2_000_000n + 53_000n * BigInt(maxHeaders)
// The payload of a checkpoint call over `headers` headers: the method's
// selector, the evidence's length, the headers' number and 44 bytes for each.
export const callBytes = (headers: number) => 4 + 4 + 2 + 44 * headers
// The most pages of payments that the service looks through for one that is
// worth receiving, at the node's 50 a page.
const PAYMENT_PAGES = 10
// The longest that the alert command may take for one alert. The webhook
// command gives up within about 33 seconds.
export const ALERT_TIMEOUT_MS = 60_000
// The most alerts that wait for the alert command; past it the oldest go.
export const ALERT_BACKLOG = 100

export interface ServiceConfig {
  zenon: ZenonConfig
  // firstCheckpoint is the height of the vault's constant first checkpoint,
  // 0 by default: the checkpoint that the relayer builds on until a
  // finalization stores one. parameters are its module's constants, the
  // regtest fixture's by default.
  vault: { contract: string; interface: string; firstCheckpoint?: number; parameters?: VaultParameters }
  // The key of the relayer's own account, which nothing else may use.
  key: KeyConfig
  // The checkout whose `vault_evidence` decides each round.
  repository: string
  bitcoin: NodeConfig[]
  refresh: number
  intervalMs: number
  lagAlert: number
  // The input gas budget of each call, as Settlement's CallL2 takes it.
  plasmaLimit: string
  budget: { gasPerDay: number; state: string }
  // The operator's command and its arguments; each alert arrives on its
  // standard input.
  alert: string[]
  // Raises `storage` while the vault has fewer bytes of storage quota left,
  // so that the operator buys more before a call fails for want of it. Only
  // for a domain that keeps storage quotas.
  storageAlert?: number
  // For a relayer beside another one: for how many Momentums it leaves each
  // call that can wait to that one. Raises `stepped-in` once it makes one.
  standby?: number
  // The operator's command for a sign of life, which the service runs after it
  // has read the vault, at most once in everyMs. A monitor elsewhere tells the
  // operator when the signs stop. If this machine or its network is down, no
  // alert can.
  heartbeat?: { command: string[]; everyMs: number }
}

function fail(message: string): never {
  throw new ConfigError(`The relayer's configuration ${message}`)
}

// Checks the configuration's shape and ranges.
export function parseConfig(text: string): ServiceConfig {
  const config = JSON.parse(text) as ServiceConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  const { vault, bitcoin, budget } = config
  checkCommon(config, fail)
  const { parameters = REGTEST } = vault
  if (typeof parameters !== "object" || parameters === null || !usable(parameters)) {
    fail("needs the vault's parameters: maxHeaders, at most 2015, at least 48 above depth, and life above delay")
  }
  const { maxHeaders } = parameters
  if (!Array.isArray(bitcoin) || bitcoin.length === 0) fail("needs at least one Bitcoin node")
  for (const node of bitcoin) checkNode(node, fail)
  if (!isInteger(config.refresh, 1) || config.refresh > 48) fail("needs a refresh interval of 1 to 48 blocks")
  if (!isInteger(config.intervalMs, 1) || !isInteger(config.lagAlert, 1)) fail("needs an interval and a lag alert")
  if (config.intervalMs > MAX_INTERVAL_MS) fail(`needs an interval of at most ${MAX_INTERVAL_MS} ms`)
  const least = leastPlasmaLimit(maxHeaders)
  if (!/^[1-9][0-9]*$/.test(config.plasmaLimit) || BigInt(config.plasmaLimit) < least) {
    fail(`needs a plasma limit of at least ${least}, which a call over ${maxHeaders} headers needs`)
  }
  if (!budget || !isInteger(budget.gasPerDay, 1) || !isText(budget.state)) fail("needs a daily gas budget and its state file")
  if (!Array.isArray(config.alert) || config.alert.length === 0 || !config.alert.every(isText)) {
    fail("needs the alert command")
  }
  if (config.storageAlert !== undefined && !isInteger(config.storageAlert, 1)) {
    fail("needs a positive number of bytes for its storage alert")
  }
  if (config.standby !== undefined && !canStandBy(config.standby, parameters)) {
    fail(`cannot stand by for more than ${Math.floor((parameters.life - parameters.delay) / 2)} Momentums`)
  }
  const { heartbeat } = config
  if (heartbeat !== undefined && !(Array.isArray(heartbeat.command) && heartbeat.command.length > 0 &&
    heartbeat.command.every(isText) && isInteger(heartbeat.everyMs, 1))) {
    fail("needs a command and an interval for its heartbeat")
  }
  return config
}

// The vault's state at one batch, and how many of the domain's inputs led to
// it. Two executors can cut the same inputs into other batches, so a batch's
// number does not tell which of their states is newer.
export interface StateRead {
  view: VaultView
  inputs: bigint
}

// What is wrong with the operator's own executor or with the domain's gateway.
export interface Lacks {
  executor?: string
  gateway?: string
}

// The newest state of the two that a relayer read: its own executor's at
// that executor's newest batch, and Settlement's from the domain's gateway.
// The own executor is as much the operator's as this service and its Bitcoin
// nodes, so its state needs no root in Settlement, but it must hold as many
// inputs. One of the two may be missing.
export function newest<T extends { inputs: bigint }>(
  own: PromiseSettledResult<T>, settled: PromiseSettledResult<T>,
): { state: T; lacks: Lacks } {
  if (own.status === "fulfilled") {
    if (settled.status === "rejected") {
      return { state: own.value, lacks: { gateway: `The domain's gateway shows no state: ${message(settled.reason)}` } }
    }
    if (own.value.inputs >= settled.value.inputs) return { state: own.value, lacks: {} }
  }
  if (settled.status === "rejected") throw settled.reason
  const why = own.status === "rejected"
    ? message(own.reason) : `it has run ${own.value.inputs} inputs, and Settlement's batches hold ${settled.value.inputs}`
  return { state: settled.value, lacks: { executor: `The own executor shows no newer state: ${why}` } }
}

export function newestView(own: PromiseSettledResult<StateRead>, settled: PromiseSettledResult<StateRead>): VaultView {
  const { state, lacks } = newest(own, settled)
  return { ...state.view, ...lacks }
}

// Tells since when the own executor stands still although Settlement has taken
// more inputs than it has run. Nothing else would show that while no batch is
// settled either.
export class Standstill {
  private inputs?: bigint
  private since = 0n

  // The Momentum at which the relayer first saw it stand where it stands now,
  // if it lacks any of the inputs that Settlement has `received`.
  at(inputs: bigint, received: bigint, momentum: bigint): bigint | undefined {
    if (inputs >= received) {
      this.inputs = undefined
      return undefined
    }
    if (inputs !== this.inputs) [this.inputs, this.since] = [inputs, momentum]
    return this.since
  }
}

// What a relayer keeps over a restart: the gas that its budget spent and, for
// the vault that holds a light client, the alerts whose end its operator has
// not heard of.
export interface Kept {
  spent: GasBudget["spent"]
  raised?: string[]
}

// What the state file holds, or nothing yet.
export async function loadKept(path: string): Promise<Required<Kept>> {
  let text: string
  try {
    text = await readFile(path, "utf8")
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { spent: [], raised: [] }
    throw error
  }
  const { spent, raised = [] } = JSON.parse(text) as { spent: unknown; raised?: unknown }
  if (!Array.isArray(spent) || !spent.every((entry) => isInteger(entry?.at, 0) && isInteger(entry?.gas, 0)) ||
    !Array.isArray(raised) || !raised.every(isText)) {
    throw new ConfigError(`The budget state ${path} is malformed`)
  }
  return { spent, raised }
}

// Replaces the state file in one rename, so a crash leaves the old or the
// new state. The new one is on the disk before that, or a power cut could
// leave an empty file, with which the relayer does not start again.
export function saveKept(path: string, kept: Kept): void {
  const file = openSync(`${path}.next`, "w", 0o600)
  try {
    writeFileSync(file, JSON.stringify(kept) + "\n")
    fsyncSync(file)
  } finally {
    closeSync(file)
  }
  renameSync(`${path}.next`, path)
}

// Hands one alert to the operator's command.
export async function sendAlert(command: string[], alert: Alert, timeoutMs = ALERT_TIMEOUT_MS): Promise<void> {
  await runCommand("alert", command, JSON.stringify(alert) + "\n", timeoutMs)
}

// Runs a command of the operator's, which must exit with 0 within
// `timeoutMs`. One that is still running then is killed.
async function runCommand(kind: "alert" | "heartbeat", command: string[], input: string, timeoutMs: number): Promise<void> {
  const [program, ...args] = command
  const child = spawn(program, args, { stdio: ["pipe", "ignore", "inherit"] })
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    child.kill("SIGKILL")
  }, timeoutMs)
  try {
    const code = await new Promise<number | null>((resolve, reject) => {
      child.once("error", reject)
      child.once("close", resolve)
      // A command that exits without reading its input closes the pipe.
      child.stdin.on("error", () => undefined)
      child.stdin.end(input)
    })
    if (timedOut) throw new Error(`The ${kind} command did not finish in ${timeoutMs} ms`)
    if (code !== 0) throw new Error(`The ${kind} command exited with ${code}`)
  } finally {
    clearTimeout(timer)
  }
}

// Gives a sign of life through the operator's command, at most once in
// `everyMs`. One that fails is due again at once.
export class Heartbeat {
  private last = Number.NEGATIVE_INFINITY
  private running = false
  private readonly command: string[]
  private readonly everyMs: number
  private readonly now: () => number
  private readonly timeoutMs: number

  constructor(command: string[], everyMs: number, now: () => number = Date.now, timeoutMs = ALERT_TIMEOUT_MS) {
    this.command = command
    this.everyMs = everyMs
    this.now = now
    this.timeoutMs = timeoutMs
  }

  // Returns why the command failed, if it did.
  async beat(): Promise<string | undefined> {
    const at = this.now()
    if (this.running || at < this.last + this.everyMs) return undefined
    this.running = true
    try {
      await runCommand("heartbeat", this.command, "", this.timeoutMs)
      this.last = at
      return undefined
    } catch (error) {
      return message(error)
    } finally {
      this.running = false
    }
  }
}

// The alerts on their way to the operator's command, in order. One that the
// command does not take stays first and is tried again later, so a webhook
// that is down delays the alerts behind it but loses none of the last
// ALERT_BACKLOG.
export class AlertOutbox {
  readonly pending: Alert[] = []
  dropped = 0
  private readonly send: (alert: Alert) => Promise<void>
  private readonly backlog: number

  constructor(send: (alert: Alert) => Promise<void>, backlog = ALERT_BACKLOG) {
    this.send = send
    this.backlog = backlog
  }

  add(alert: Alert): void {
    this.pending.push(alert)
    const over = this.pending.length - this.backlog
    if (over > 0) {
      this.pending.splice(0, over)
      this.dropped += over
    }
  }

  // Delivers the pending alerts in order, and stops at the first that the
  // command does not take; returns its error.
  async flush(): Promise<string | undefined> {
    while (this.pending.length > 0) {
      try {
        await this.send(this.pending[0])
      } catch (error) {
        return error instanceof Error ? error.message : String(error)
      }
      this.pending.shift()
    }
    return undefined
  }
}

// What the service starts with: its configuration, key, the vault's
// interface and the budget's spent gas. Any failure here is a ConfigError.
export async function prepare(configPath: string, env: NodeJS.ProcessEnv = process.env) {
  try {
    const config = parseConfig(await readFile(configPath, "utf8"))
    const key = await loadKey(config.key, env)
    const iface = parseInterface(JSON.parse(await readFile(config.vault.interface, "utf8")))
    const { spent } = await loadKept(config.budget.state)
    return { config, key, iface, spent }
  } catch (error) {
    if (error instanceof ConfigError) throw error
    throw new ConfigError(error instanceof Error ? error.message : String(error))
  }
}

// Checks what the service starts with, without connecting to any node.
async function check(configPath: string): Promise<void> {
  const { config, key, spent } = await prepare(configPath)
  console.log("SPV_RELAYER_CHECKED", JSON.stringify({
    caller: key.address.toString(), contract: config.vault.contract, nodes: config.bitcoin.length, spent: spent.length,
  }))
}

async function service(configPath: string): Promise<void> {
  const { config, key, iface, spent } = await prepare(configPath)
  const contract = config.vault.contract
  const firstCheckpoint = config.vault.firstCheckpoint ?? 0
  // An executor runs an input a few Momentums after Settlement has taken it.
  // A third of the checkpoint's delay leaves the operator the rest of it.
  const standstillAfter = BigInt(Math.ceil((config.vault.parameters ?? REGTEST).delay / 3))
  const budget: GasBudget = { limit: config.budget.gasPerDay, windowMs: DAY_MS, spent }

  const client = await VaultClient.connect({
    zenon: config.zenon, contract, iface, key, plasmaLimit: BigInt(config.plasmaLimit), needsQuota: config.storageAlert !== undefined,
  })
  const { zenon } = client

  let stopping = false
  const wakers = new Set<() => void>()
  const pause = (ms: number) => new Promise<void>((resolve) => {
    if (stopping) return resolve()
    const wake = () => {
      clearTimeout(timer)
      wakers.delete(wake)
      resolve()
    }
    const timer = setTimeout(wake, ms)
    wakers.add(wake)
  })
  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.once(signal, () => {
      stopping = true
      for (const wake of [...wakers]) wake()
    })
  }

  const viewOf = async (tag: "latest" | "pending"): Promise<StateRead> => {
    const { leaf, quota, inputs } = await client.snapshot(tag, "checkpoint_fields")
    const checkpoint = checkpointHeight(await leaf("checkpoint_fields"), firstCheckpoint)
    const stored = await leaf("checkpoint_hash")
    const bestHash = await leaf("best_hash")
    const bestWork = await leaf("best_work")
    const bits = await leaf("proposed")
    // Written with the first best tip.
    const late = await leaf("late")
    const proposals: Proposal[] = []
    if (bits !== null) {
      const set = BigInt(`0x${bits}`)
      for (let offset = 0; offset < 48; offset += 1) {
        if (((set >> BigInt(offset)) & 1n) === 0n) continue
        const height = checkpoint + 1 + offset
        const hash = await leaf("proposal_hashes", [height])
        const proposedAt = await leaf("proposal_momentums", [height])
        if (hash === null || proposedAt === null) throw new Error(`The proposal at ${height} is incomplete`)
        proposals.push({ height, hash, momentum: BigInt(`0x${proposedAt}`) })
      }
      if (set >> 48n !== 0n) throw new Error("A proposal lies more than 48 blocks above the checkpoint")
    }
    const bought = await quota()
    const view = {
      ...(bought === undefined ? {} : { quota: bought }),
      checkpoint, checkpointHash: stored, bestHash, bestWork, proposals,
      ...(late === null ? {} : { late: BigInt(`0x${late}`) }), momentum: await client.momentum(),
    }
    return { view, inputs: await inputs() }
  }
  const standstill = new Standstill()
  const view = async (): Promise<VaultView> => {
    const { domain, received } = await client.domain()
    const about = { domain, account: await account() }
    if (!client.beside) return { ...(await viewOf("latest")).view, ...about }
    const [own, latest] = await Promise.allSettled([retried(() => viewOf("pending")), viewOf("latest")])
    const newest = { ...newestView(own, latest), ...about }
    if (own.status === "rejected") return newest
    const since = standstill.at(own.value.inputs, received, newest.momentum)
    if (newest.executor !== undefined || since === undefined || newest.momentum < since + standstillAfter) return newest
    return { ...newest, executor: `The own executor has run ${own.value.inputs} of ${received} inputs since Momentum ${since}` }
  }
  const nodes = config.bitcoin.flatMap((node) => ["--rpc-port", String(node.rpcPort), "--cookie", node.cookie])
  const decide = async (args: string[]): Promise<Decision> => {
    const { stdout } = await run("python3", [
      "-B", "-m", "vault_evidence.spv_relayer", ...nodes, ...args, "--lag-alert", String(config.lagAlert),
    ], { cwd: config.repository, timeout: 4 * 60 * 1000, maxBuffer: 1024 * 1024 })
    const lines = stdout.trim().split("\n")
    return JSON.parse(lines[lines.length - 1]) as Decision
  }
  // What the account can pay with. While its ZNN is short, the service
  // receives the ZNN that was sent to it, since only this process should
  // extend the account's chain. A payment below the price of one call would
  // cost it plasma for next to nothing, and anybody can send many.
  const longest = new Uint8Array(callBytes((config.vault.parameters ?? REGTEST).maxHeaders))
  const account = async (): Promise<AccountView> => {
    const api = zenon.embedded.settlement
    const [prices, info, { maxPlasma }, price] = await Promise.all([
      api.getPeripheryConfig(), zenon.ledger.getAccountInfoByAddress(key.address), zenon.embedded.plasma.get(key.address),
      client.price(),
    ])
    const asked = (base: number) => Math.ceil(base * price)
    const address = key.address.toString()
    let znn = info?.balanceInfoMap[ZNN_ZTS.toString()]?.balance ?? 0n
    if (longest.length <= settlement.MaxCallPayload) {
      const { data } = client.template(longest)
      return { address, znn, price: 0n, plasma: maxPlasma, block: asked(settlement.sendPlasma(data.length)) }
    }
    if (prices === null) throw new Error("Settlement names no price for a payload in chunks")
    const plan = settlement.planChunkedInput(longest, { znnPerByteOfPayload: prices.znnPerByteOfPayload }, maxPlasma)
    const wanted = CALLS_AHEAD * plan.fee
    const page = async (index: number) => await zenon.ledger.getUnreceivedBlocksByAddress(key.address, index)
    for (const payment of znn < wanted ? await waiting(page, PAYMENT_PAGES) : []) {
      const amount = BigInt(payment.amount.toString())
      if (znn >= wanted || payment.tokenStandard.toString() !== ZNN_ZTS.toString() || amount < plan.fee) continue
      await client.publish(AccountBlockTemplate.receive(payment.hash))
      znn += amount
    }
    return { address, znn, price: plan.fee, plasma: maxPlasma, block: asked(plan.maxChunkPlasma) }
  }
  // Sends the call and returns the gas that it used.
  const submit = async (decision: Decision): Promise<number> => {
    if (decision.method === null || decision.evidence === null) throw new Error(`No call for ${decision.action}`)
    const evidence = Buffer.from(decision.evidence, "hex")
    const { gasUsed } = await client.call(decision.method, [evidence], evidence.length, (record) =>
      console.log("SPV_RELAYER_CALL", JSON.stringify(record)))
    return gasUsed
  }

  const outbox = new AlertOutbox((alert) => sendAlert(config.alert, alert))
  // Delivers the pending alerts. A failure is reported, not thrown, so that
  // it does not fail the round.
  const deliver = async () => {
    const error = await outbox.flush()
    if (error !== undefined) {
      console.log("SPV_RELAYER_ALERT_UNDELIVERED", JSON.stringify({
        pending: outbox.pending.length, dropped: outbox.dropped, error,
      }))
    }
  }
  const { heartbeat } = config
  const heart = heartbeat === undefined ? undefined : new Heartbeat(heartbeat.command, heartbeat.everyMs)
  const io: RelayerIO = {
    // Each round first tries the alerts that are still pending. A sign of life
    // does not hold it up.
    view: async () => {
      if (outbox.pending.length > 0) await deliver()
      const seen = await view()
      void heart?.beat().then((error) => {
        if (error !== undefined) console.log("SPV_RELAYER_HEARTBEAT_FAILED", JSON.stringify({ error }))
      })
      return seen
    },
    decide, submit,
    waitForMomentum: async (at, timeoutMs) => {
      const deadline = Date.now() + timeoutMs
      for (;;) {
        if (await client.momentum() >= at) return true
        const left = deadline - Date.now()
        if (left <= 0 || stopping) return false
        await pause(Math.min(POLL_MS, left))
      }
    },
    sleep: pause,
    // The budget's state is saved after each round, before the round is
    // reported, so a restart keeps every call that a reported round made.
    log: (round: Round) => {
      saveKept(config.budget.state, { spent: budget.spent })
      console.log("SPV_RELAYER_ROUND", JSON.stringify(round))
    },
    alert: async (alert) => {
      console.log("SPV_RELAYER_ALERT", JSON.stringify(alert))
      outbox.add(alert)
      await deliver()
    },
  }
  console.log("SPV_RELAYER_STARTED", JSON.stringify({
    caller: key.address.toString(), contract, nodes: config.bitcoin.length, spent: budget.spent.length,
  }))
  await relay(io, {
    refresh: config.refresh, vault: config.vault.parameters, intervalMs: config.intervalMs, timeoutMs: Number.POSITIVE_INFINITY, budget,
    keepRunning: true, until: () => false, stopped: () => stopping, storageAlert: config.storageAlert, standby: config.standby,
  })
  saveKept(config.budget.state, { spent: budget.spent })
  client.close()
  if (outbox.pending.length > 0) await deliver()
  console.log("SPV_RELAYER_STOPPED", JSON.stringify({ spent: budget.spent.length, undelivered: outbox.pending.length }))
}

const invoked = process.argv[1]
if (invoked !== undefined && realpathSync(invoked) === realpathSync(fileURLToPath(import.meta.url))) {
  const checking = process.argv[2] === "--check"
  const main = checking ? check : service
  main(process.argv[checking ? 3 : 2] ?? "").then(
    () => process.exit(0),
    (error) => {
      console.log("SPV_RELAYER_FAILED", error instanceof Error ? error.message : String(error))
      process.exit(error instanceof ConfigError ? EXIT_CONFIG : 1)
    },
  )
}
