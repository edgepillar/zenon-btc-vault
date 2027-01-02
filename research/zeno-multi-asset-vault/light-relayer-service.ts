// The relayer of the vault that holds a Bitcoin light client, as its own process. It reads a JSON configuration, signs with
// its own key from an encrypted Zenon key file, decides with `vault_evidence.light_relayer` from a Bitcoin node, and runs the
// loop of light-relayer.ts until SIGTERM or SIGINT. It keeps its gas budget in a state file, hands each alert to its
// operator's command, and gives a sign of life, as spv-relayer-service.ts does. The state file also holds the alerts
// whose end the command has not taken yet, so that a relayer that starts again can tell of it. A configuration, key,
// interface or state file that it cannot start with ends it with exit status 78. With --check it only checks them.
//
//   tsx light-relayer-service.ts light-relayer.json
//   tsx light-relayer-service.ts --check light-relayer.json
import { realpathSync } from "node:fs"
import { spawn } from "node:child_process"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { parseInterface } from "zeno-client"
import { relayLight, type LightDecision, type LightIO, type LightMemory, type NodeAlert } from "./light-relayer.js"
import { checkRules, readRules, type ModuleRules } from "./light-rules.js"
import {
  awaited, changing, checkCommon, checkNode, ConfigError, EXIT_CONFIG, isInteger, isText, loadKey, message, retried, SILENT_MS, VaultClient,
  type KeyConfig, type NodeConfig, type ZenonConfig,
} from "./spv-client.js"
import { AlertOutbox, Heartbeat, loadKept, newest, saveKept, sendAlert, Standstill, type Lacks } from "./spv-relayer-service.js"
import type { GasBudget } from "./spv-relayer.js"

const DAY_MS = 24 * 60 * 60 * 1000
const DECISION_TIMEOUT_MS = 4 * 60 * 1000
// For how long a decision may look for a transaction whose first output somebody has spent. A node without a transaction
// index then lists every block down from its tip, some hundred in a second or a few on a small machine.
export const SEARCH_TIMEOUT_MS = 60 * 60 * 1000
// The least gas that every call of the vault fits, with the starting values of Zeno's next gas table.
export const LIGHT_PLASMA_LIMIT = 2_000_000n
// The arguments of the relayer's longest call, which hands over eight blocks in 44 bytes each.
const LONGEST = [0n, new Uint8Array(32), new Uint8Array(8 * 44)]

export interface LightServiceConfig {
  zenon: ZenonConfig
  // The rules are the file that the module's build writes.
  vault: { contract: string; interface: string; rules: string }
  // The key of the relayer's own account, which nothing else may use.
  key: KeyConfig
  // The checkout whose `vault_evidence` decides each round.
  repository: string
  // One or more nodes. The relayer follows the heaviest chain that holds the client's root.
  bitcoin: NodeConfig[]
  // After how many blocks behind the followed node another one is worth an alert.
  lagAlert: number
  // For how many minutes a node may see no block without an alert, if there is a limit.
  ageAlert?: number
  // How often it looks at its node.
  intervalMs: number
  // How many Momentums before the client's clock would stand an input goes out.
  margin: number
  // The input gas budget of each call, as Settlement's CallL2 takes it.
  plasmaLimit: string
  // Below how many bytes of storage quota left the operator hears of it. Anyone can buy the vault more.
  storageAlert: number
  budget: { gasPerDay: number; state: string }
  alert: string[]
  heartbeat?: { command: string[]; everyMs: number }
}

function fail(reason: string): never {
  throw new ConfigError(`The relayer's configuration ${reason}`)
}

export function parseLightConfig(text: string): LightServiceConfig {
  const config = JSON.parse(text) as LightServiceConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  checkCommon(config, fail)
  if (!isText(config.vault.rules)) fail("needs the file with the module's rules")
  if (!Array.isArray(config.bitcoin) || config.bitcoin.length === 0) fail("needs one or more Bitcoin nodes")
  for (const node of config.bitcoin) checkNode(node, fail)
  if (!isInteger(config.intervalMs, 1) || !isInteger(config.lagAlert, 1)) fail("needs an interval and a lag alert")
  if (config.ageAlert !== undefined && !isInteger(config.ageAlert, 1)) fail("needs an age alert of at least a minute, or none")
  if (!isInteger(config.margin, 0)) fail("needs a margin in Momentums")
  if (!/^[1-9][0-9]*$/.test(config.plasmaLimit) || BigInt(config.plasmaLimit) < LIGHT_PLASMA_LIMIT) {
    fail(`needs a plasma limit of at least ${LIGHT_PLASMA_LIMIT}, which every call of the vault fits`)
  }
  if (!isInteger(config.storageAlert, 1)) fail("needs the storage quota left, in bytes, that is worth an alert")
  if (!config.budget || !isInteger(config.budget.gasPerDay, 1) || !isText(config.budget.state)) {
    fail("needs a daily gas budget and its state file")
  }
  const command = (value: unknown): boolean => Array.isArray(value) && value.length > 0 && value.every(isText)
  if (!command(config.alert)) fail("needs the alert command")
  const { heartbeat } = config
  if (heartbeat !== undefined && !(command(heartbeat.command) && isInteger(heartbeat.everyMs, 1))) {
    fail("needs a command and an interval for its heartbeat")
  }
  return config
}

// What the service starts with. Any failure here is a ConfigError.
export async function prepareLight(configPath: string, env: NodeJS.ProcessEnv = process.env) {
  try {
    const config = parseLightConfig(await readFile(configPath, "utf8"))
    const key = await loadKey(config.key, env)
    const iface = parseInterface(JSON.parse(await readFile(config.vault.interface, "utf8")))
    const rules = await readRules(config.vault.rules)
    if (config.margin >= rules.client.patience) fail(`needs a margin below the client's patience of ${rules.client.patience} Momentums`)
    const { spent, raised } = await loadKept(config.budget.state)
    return { config, key, iface, rules, spent, raised }
  } catch (error) {
    if (error instanceof ConfigError) throw error
    throw new ConfigError(message(error))
  }
}

// How `vault_evidence.light_relayer` is asked for a round's decision: the nodes, the module's rules, what the operator has
// configured, and what the loop remembers.
export function decisionArgs(
  config: Pick<LightServiceConfig, "margin" | "lagAlert" | "ageAlert">, { client, room }: Pick<ModuleRules, "client" | "room">,
  nodes: NodeConfig[], { last, sent, cap, filling, spare, hold }: LightMemory,
): string[] {
  const given = (name: string, ...values: (string | number | undefined)[]) =>
    values.every((value) => value !== undefined) ? [`--${name}`, ...values.map(String)] : []
  return [
    "vault_evidence.light_relayer", ...nodes.flatMap(({ rpcPort, cookie }) => [...given("rpc-port", rpcPort), ...given("cookie", cookie)]),
    "decide", ...given("depth", client.depth), ...given("delay", client.delay), ...given("patience", client.patience),
    ...given("steps", client.steps), ...given("room", room), ...given("margin", config.margin), ...given("lag-alert", config.lagAlert),
    ...given("age-alert", config.ageAlert), ...given("last", String(last)),
    ...sent.flatMap(({ height, hash }) => given("sent", height, hash)),
    ...given("cap", cap), ...given("spare", spare), ...given("filling", filling), ...given("hold", hold),
  ]
}

// Runs a module of the repository with `input` on its standard input and returns the JSON on its last line of output. If
// it fails, the last line of its errors says why.
export async function python<T>(repository: string, args: string[], input: string, timeout = DECISION_TIMEOUT_MS): Promise<T> {
  const child = spawn("python3", ["-B", "-m", ...args], { cwd: repository, stdio: ["pipe", "pipe", "pipe"], timeout })
  const chunks: Buffer[] = []
  child.stdout.on("data", (chunk: Buffer) => chunks.push(chunk))
  const errors: Buffer[] = []
  child.stderr.on("data", (chunk: Buffer) => errors.push(chunk))
  child.stdin.on("error", () => undefined)
  child.stdin.end(input)
  const code = await new Promise<number | null>((resolve, reject) => {
    child.once("error", reject)
    child.once("close", resolve)
  })
  if (code !== 0) {
    const last = Buffer.concat(errors).toString("utf8").trim().split("\n").at(-1) ?? ""
    const reason = last.replace(/^regtest\.\w+: /, "").slice(0, 500)
    throw new Error(code === null ? "The decision took too long" : `The decision ended with ${code}: ${reason}`)
  }
  const lines = Buffer.concat(chunks).toString("utf8").trim().split("\n")
  return JSON.parse(lines[lines.length - 1]) as T
}

// Chooses the state that a round decides from. An operator's own executor shows a call before Settlement holds its batch, and
// also while nobody settles the domain. If it is down or behind, Settlement's newest batch has to do, and if the domain's
// gateway is down, the own executor's. If the own executor stands still while no batch comes either, only the inputs that
// Settlement has taken tell so, and that counts after `patience` Momentums.
export class Sight {
  private readonly standstill = new Standstill()
  private readonly patience: bigint

  constructor(patience: number) {
    this.patience = BigInt(patience)
  }

  // `own` is missing where the operator runs no executor.
  of<T extends { inputs: bigint }>(
    settled: PromiseSettledResult<T>, own: PromiseSettledResult<T> | undefined, { received, waitingSince }: Domain, momentum: bigint,
  ): { state: T; lacks: Lacks & { unsettled?: string } } {
    if (own === undefined) {
      if (settled.status === "rejected") throw settled.reason
      return { state: settled.value, lacks: {} }
    }
    const { state, lacks } = newest(own, settled)
    const since = own.status === "fulfilled" ? this.standstill.at(own.value.inputs, received, momentum) : undefined
    const late = (start: bigint | undefined): start is bigint => start !== undefined && momentum >= start + this.patience
    if (late(since)) lacks.executor ??= `The own executor has run ${state.inputs} of ${received} inputs since Momentum ${since}`
    if (!late(waitingSince)) return { state, lacks }
    return { state, lacks: { ...lacks, unsettled: `The domain's inputs have waited for a batch since Momentum ${waitingSince}` } }
  }
}

// How many inputs of the domain Settlement has taken, and since when the oldest one without a batch waits.
interface Domain {
  received: bigint
  waitingSince?: bigint
}

async function check(configPath: string): Promise<void> {
  const { config, key, spent } = await prepareLight(configPath)
  console.log("LIGHT_RELAYER_CHECKED", JSON.stringify({
    caller: key.address.toString(), contract: config.vault.contract, spent: spent.length,
  }))
}

async function service(configPath: string): Promise<void> {
  const { config, key, iface, rules, spent, raised } = await prepareLight(configPath)
  const { contract } = config.vault
  const budget: GasBudget = { limit: config.budget.gasPerDay, windowMs: DAY_MS, spent }
  // The first round that finds the Zenon node and a gateway connects to them. Until then each one fails, and its operator
  // hears why, as when they go later. After a restart of the machine they may take longer than systemd would try again.
  let connection: VaultClient | undefined
  const connected = async (): Promise<VaultClient> => connection ??= await VaultClient.connect({
    zenon: config.zenon, contract, iface, key, plasmaLimit: BigInt(config.plasmaLimit),
  })

  let stopping = false
  const wakers = new Set<() => void>()
  const sleep = (ms: number) => new Promise<void>((resolve) => {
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

  // The alerts whose end the operator has not heard of.
  const told = new Set(raised)
  const save = () => saveKept(config.budget.state, { spent: budget.spent, raised: [...told] })
  const outbox = new AlertOutbox(async (alert) => {
    await sendAlert(config.alert, alert)
    if (alert.state === "raised") told.add(alert.key)
    else told.delete(alert.key)
  })
  // A failure to deliver is reported, not thrown, so that it does not fail the round.
  const deliver = async () => {
    const error = await outbox.flush()
    try {
      save()
    } catch {
      // The next round that comes to its end finds the disk full as well, and says so.
    }
    if (error !== undefined) {
      console.log("LIGHT_RELAYER_ALERT_UNDELIVERED", JSON.stringify({ pending: outbox.pending.length, dropped: outbox.dropped, error }))
    }
  }
  const { heartbeat } = config
  const heart = heartbeat === undefined ? undefined : new Heartbeat(heartbeat.command, heartbeat.everyMs)
  // The node that a round's first decision has chosen, and what was wrong with the others.
  let chosen: { node: NodeConfig; alerts: NodeAlert[] } | undefined
  let checked = false
  const sight = new Sight(Math.ceil(rules.client.delay / 3))
  const io: LightIO = {
    open: async () => {
      chosen = undefined
      if (outbox.pending.length > 0) await deliver()
      const client = await connected()
      if (!checked) await checkRules(client, contract, rules)
      checked = true
      const read = async (tag: "latest" | "pending") => {
        const { leaf, quota, inputs } = await retried(() => client.snapshot(tag, `0x${Buffer.from("head").toString("hex")}`))
        return { leaf, kept: await retried(quota), inputs: await retried(inputs) }
      }
      const [settled, own] = await Promise.allSettled([read("latest"), ...(client.beside ? [read("pending")] : [])])
      const momentum = await client.momentum()
      const { domain: { closed, waitingSince }, received } = await client.domain()
      const { state: { leaf, kept, inputs }, lacks } = sight.of(settled, own, { received, waitingSince }, momentum)
      const change = await client.change()
      const plasma = await client.plasma("relay", LONGEST)
      void heart?.beat().then((error) => {
        if (error !== undefined) console.log("LIGHT_RELAYER_HEARTBEAT_FAILED", JSON.stringify({ error }))
      })
      return {
        momentum, inputs, ...lacks, read: async (raw) => await leaf(`0x${raw}`), plasma: { address: key.address.toString(), ...plasma },
        ...(kept === undefined ? {} : { storageLeft: kept.purchased - kept.used }),
        // Every call of the relayer fits one send, which a paused status lets pass.
        ...(closed === undefined || closed.short ? {} : { closed }),
        ...(change === undefined ? {} : { change: changing(change) }),
      }
    },
    decide: async (values, momentum, memory) => {
      const nodes = chosen === undefined ? config.bitcoin : [chosen.node]
      const answer = await python<(LightDecision | { missing: string }) & { node: number | null; alerts: NodeAlert[] }>(
        config.repository, decisionArgs(config, rules, nodes, memory), JSON.stringify({ momentum: Number(momentum), values }))
      if (chosen === undefined && answer.node !== null) chosen = { node: nodes[answer.node - 1], alerts: answer.alerts }
      return "missing" in answer ? { missing: answer.missing } : { ...answer, alerts: chosen?.alerts ?? [] }
    },
    submit: async ({ method, height, parent, records }) => {
      if (method === null) throw new Error("No call to send")
      const client = await connected()
      const headers = Buffer.from(records, "hex")
      const args = method !== "relay" ? [] : [BigInt(height ?? 0), Buffer.from(parent ?? "", "hex"), headers]
      const { record } = await client.send(method, args, headers.length, (made) =>
        console.log("LIGHT_RELAYER_CALL", JSON.stringify(made)))
      const gas = record.then(({ gasUsed }) => gasUsed)
      // The loop has to take care of the call even if the node does not answer now.
      gas.catch(() => undefined)
      const inputs = await awaited("the domain's inputs", async () => (await client.domain()).received, { silentMs: SILENT_MS })
      return { inputs, gas }
    },
    sleep,
    // The loop takes a budget that a full disk does not hold for a failure, and goes on.
    log: (round) => {
      console.log("LIGHT_RELAYER_ROUND", JSON.stringify(round))
      save()
    },
    alert: async (alert) => {
      console.log("LIGHT_RELAYER_ALERT", JSON.stringify(alert))
      outbox.add(alert)
      await deliver()
    },
  }
  console.log("LIGHT_RELAYER_STARTED", JSON.stringify({
    caller: key.address.toString(), contract, spent: budget.spent.length, raised,
  }))
  await relayLight(io, {
    intervalMs: config.intervalMs, storageAlert: config.storageAlert, budget, raised, stopped: () => stopping,
  })
  connection?.close()
  if (outbox.pending.length > 0) await deliver()
  save()
  console.log("LIGHT_RELAYER_STOPPED", JSON.stringify({ spent: budget.spent.length, undelivered: outbox.pending.length }))
}

const invoked = process.argv[1]
if (invoked !== undefined && realpathSync(invoked) === realpathSync(fileURLToPath(import.meta.url))) {
  const checking = process.argv[2] === "--check"
  const main = checking ? check : service
  main(process.argv[checking ? 3 : 2] ?? "").then(
    () => process.exit(0),
    (error) => {
      console.log("LIGHT_RELAYER_FAILED", message(error))
      process.exit(error instanceof ConfigError ? EXIT_CONFIG : 1)
    },
  )
}
