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
import { execFile, spawn } from "node:child_process"
import { realpathSync, renameSync, writeFileSync } from "node:fs"
import { readFile, stat } from "node:fs/promises"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import {
  GatewayClient, interfaceEncoderFor, nodeSendSource, nodeSettlementSource, NotFoundError, parseInterface, StaleAnswerError,
  zenoSelectorV1, type ContractsProfile, type ReadAnswer, type ReceiptResult, type RootChecked, type Tag,
} from "zeno-client"
import {
  AccountBlockTemplate, GetRequiredPowParam, Hash, KeyFile, settlement, Zenon, ZNN_ZTS, type KeyFileEncryptedData, type KeyPair,
  type SettlementDomainInfo, type SettlementPauseState,
} from "znn-typescript-sdk"
import {
  CALLS_AHEAD, REGTEST, relay, RevertedCall, usable, type AccountView, type Alert, type Decision, type DomainView, type GasBudget,
  type Proposal, type RelayerIO, type Round, type VaultParameters, type VaultView,
} from "./spv-relayer.js"

const run = promisify(execFile)
const DAY_MS = 24 * 60 * 60 * 1000
const POLL_MS = 2_000
const RECEIPT_TIMEOUT_MS = 10 * 60 * 1000
// How often a read is tried while the gateway and the node are a batch
// apart, which passes.
const READ_ATTEMPTS = 5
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
// The exit status for what the service cannot start with, sysexits.h's
// EX_CONFIG.
export const EXIT_CONFIG = 78

// A configuration, key, interface or budget state that the service cannot
// start with.
export class ConfigError extends Error {}

export interface ServiceConfig {
  // executor is the gateway beside the operator's own executor, if there is
  // one. Its state is ahead of Settlement's by the batches that nobody has
  // settled yet, so the relayer sees a call soon after Settlement received
  // it, also while the domain's executor is down. The pillarName in that
  // executor's configuration must be none that settles the domain's batches:
  // it halts where its own pillar settled a batch that it had cut otherwise.
  zenon: { node: string; gateway: string; executor?: string; chainId: number; domainId: number }
  // firstCheckpoint is the height of the vault's constant first checkpoint,
  // 0 by default: the checkpoint that the relayer builds on until a
  // finalization stores one. parameters are its module's constants, the
  // regtest fixture's by default.
  vault: { contract: string; interface: string; firstCheckpoint?: number; parameters?: VaultParameters }
  // The relayer's key: an encrypted key file in the Zenon wallet's format,
  // its password, the account index and the address that index must derive.
  // The password is in a file that only its owner can read, or in the
  // systemd credential that passwordCredential names.
  key: { file: string; passwordFile?: string; passwordCredential?: string; index: number; address: string }
  // The checkout whose `vault_evidence` decides each round.
  repository: string
  bitcoin: { rpcPort: number; cookie: string }[]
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
}

// What the service prints about each call it makes, in the devnet flow's
// record format.
export interface CallRecord {
  method: string
  caller: string
  evidenceBytes: number
  payloadBytes: number
  status: string
  abortCode: number
  returnData: string
  gasUsed: number
  globalInputIndex: number
  batchId: number
  sendHash: string
}

function fail(message: string): never {
  throw new ConfigError(`The relayer's configuration ${message}`)
}

const isInteger = (value: unknown, least: number): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= least
const isText = (value: unknown): value is string => typeof value === "string" && value.length > 0

// Checks the configuration's shape and ranges.
export function parseConfig(text: string): ServiceConfig {
  const config = JSON.parse(text) as ServiceConfig
  if (typeof config !== "object" || config === null) fail("is not an object")
  const { zenon, vault, bitcoin, budget } = config
  if (!zenon || !isText(zenon.node) || !isText(zenon.gateway)) fail("needs the Zenon node and gateway URLs")
  if (zenon.executor !== undefined && !isText(zenon.executor)) fail("needs the URL of the gateway beside its own executor")
  if (!isInteger(zenon.chainId, 1) || !isInteger(zenon.domainId, 0)) fail("needs a chain ID and a domain ID")
  if (!vault || !/^[0-9a-f]{64}$/.test(vault.contract) || !isText(vault.interface)) {
    fail("needs the vault's contract ID in hex and its interface file")
  }
  if (vault.firstCheckpoint !== undefined && !(isInteger(vault.firstCheckpoint, 0) && vault.firstCheckpoint <= 0xffff_ffff)) {
    fail("needs the height of the vault's first checkpoint as a whole number of blocks")
  }
  const { parameters = REGTEST } = vault
  if (typeof parameters !== "object" || parameters === null || !usable(parameters)) {
    fail("needs the vault's parameters: maxHeaders, at most 2015, at least 48 above depth, and life above delay")
  }
  const { maxHeaders } = parameters
  const { key } = config
  if (!key || !isText(key.file) || !isInteger(key.index, 0) || !/^z1[0-9a-z]{38}$/.test(key.address)) {
    fail("needs the key file, an account index and its address")
  }
  if ((key.passwordFile === undefined) === (key.passwordCredential === undefined)) {
    fail("needs either a password file or a password credential")
  }
  if (key.passwordFile !== undefined && !isText(key.passwordFile)) fail("needs the password file's path")
  if (key.passwordCredential !== undefined && !(typeof key.passwordCredential === "string" &&
    /^[A-Za-z0-9_.@-]{1,255}$/.test(key.passwordCredential) && !/^\.\.?$/.test(key.passwordCredential))) {
    fail("needs a password credential's name, which cannot hold a slash")
  }
  if (!isText(config.repository)) fail("needs the repository")
  if (!Array.isArray(bitcoin) || bitcoin.length === 0) fail("needs at least one Bitcoin node")
  for (const node of bitcoin) {
    if (!isInteger(node?.rpcPort, 1) || node.rpcPort > 65_535 || !isText(node.cookie)) {
      fail("needs each Bitcoin node's RPC port and cookie file")
    }
  }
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
  return config
}

// What a read proves through `proofs` leaves against its batch's root, with
// both. Settlement must record the root, except where the operator's own
// executor answers for a batch that Settlement does not hold yet.
export function proven<T>(
  read: RootChecked<ReadAnswer<T>>, proofs: number, what: string, own = false,
): { result: T; batch: bigint; root: string } {
  const answer = "unverified" in read ? (own ? read.unverified : undefined) : read
  if (answer === undefined || answer.result === null || read.check.proofs !== proofs || !read.check.pathsChecked) {
    throw new Error(`The read of ${what} is not verified`)
  }
  return { result: answer.result, batch: answer.batchId, root: answer.postStateRoot }
}

// An executor can cut its batches again until Settlement holds them.
class RecutError extends Error {}

// Whether the client's error says only that the gateway and the node are a
// batch apart, that the gateway does not hold the answer yet, or that a batch
// changed between two reads.
const passes = (error: unknown) =>
  error instanceof StaleAnswerError || error instanceof NotFoundError || error instanceof RecutError

// The vault's state at one batch, and how many of the domain's inputs led to
// it. Two executors can cut the same inputs into other batches, so a batch's
// number does not tell which of their states is newer.
export interface StateRead {
  view: VaultView
  inputs: bigint
}

const message = (error: unknown) => error instanceof Error ? error.message : String(error)

// The newest state of the two that the relayer read: its own executor's at
// that executor's newest batch, and Settlement's from the domain's gateway.
// The own executor is as much the operator's as this service and its Bitcoin
// nodes, so its state needs no root in Settlement, but it must hold as many
// inputs. One of the two may be missing.
export function newestView(own: PromiseSettledResult<StateRead>, settled: PromiseSettledResult<StateRead>): VaultView {
  if (own.status === "fulfilled") {
    if (settled.status === "rejected") {
      return { ...own.value.view, gateway: `The domain's gateway shows no state: ${message(settled.reason)}` }
    }
    if (own.value.inputs >= settled.value.inputs) return own.value.view
  }
  if (settled.status === "rejected") throw settled.reason
  const { view, inputs } = settled.value
  const why = own.status === "rejected"
    ? message(own.reason) : `it has run ${own.value.inputs} inputs, and Settlement's batches hold ${inputs}`
  return { ...view, executor: `The own executor shows no newer state: ${why}` }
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

// What Settlement says about the domain, from its record and the pause for
// all domains at the node's frontier. A submit pause refuses every input and
// ends by itself, unless the administrator lifts it before. A paused status
// has no end of its own, and refuses deposits and payloads in chunks but not
// a call without a deposit that fits one send.
export function domainView(
  info: Pick<SettlementDomainInfo, "status" | "backlogSinceHeight" | "pauseState">, all: SettlementPauseState | null,
): DomainView {
  const view: DomainView = info.backlogSinceHeight === 0 ? {} : { waitingSince: BigInt(info.backlogSinceHeight) }
  const ends = [all, info.pauseState].flatMap((pause) => pause?.submitPaused ? [pause.submitEndHeight] : [])
  if (ends.length > 0) {
    const until = BigInt(Math.max(...ends))
    return { ...view, closed: { reason: `submissions are paused until Momentum ${until} at the latest`, until } }
  }
  if (info.status !== settlement.DomainStatus.ACTIVE) {
    return { ...view, closed: { reason: "the domain's status is paused", short: true } }
  }
  return view
}

// The vault's checkpoint height from its stored checkpoint fields, whose
// first four bytes hold it. Until a finalization stores them, the vault is
// at its constant first checkpoint.
export function checkpointHeight(fields: string | null, firstCheckpoint = 0): number {
  return fields === null ? firstCheckpoint : Buffer.from(fields, "hex").readUInt32BE(0)
}

// The file that holds the key's password: its password file, or its
// credential in the directory where systemd places the service's
// credentials.
export function passwordPath(key: ServiceConfig["key"], env: NodeJS.ProcessEnv = process.env): string {
  if (key.passwordFile !== undefined) return key.passwordFile
  const directory = env.CREDENTIALS_DIRECTORY
  if (!directory) {
    throw new ConfigError(`The password credential ${key.passwordCredential} needs CREDENTIALS_DIRECTORY, which systemd sets`)
  }
  return join(directory, key.passwordCredential ?? "")
}

// The relayer's key, decrypted from its key file. A password file must not
// be readable by its group or others, and a credential not by others:
// systemd lets the service's user read its credential through an ACL, whose
// mask shows as the group's bits. The key file must use at least the SDK's
// default key derivation.
export async function loadKey(key: ServiceConfig["key"], env: NodeJS.ProcessEnv = process.env): Promise<KeyPair> {
  const passwordFile = passwordPath(key, env)
  const info = await stat(passwordFile)
  const shared = key.passwordFile !== undefined ? 0o077 : 0o007
  if ((info.mode & shared) !== 0) throw new ConfigError(`The password file ${passwordFile} is readable by others`)
  const password = (await readFile(passwordFile, "utf8")).replace(/\r?\n$/, "")
  if (password.length === 0) throw new ConfigError(`The password file ${passwordFile} is empty`)
  const data = JSON.parse(await readFile(key.file, "utf8")) as KeyFileEncryptedData
  if (typeof data?.crypto?.argon2Params !== "object" || data.crypto.argon2Params === null) {
    throw new ConfigError(`The key file ${key.file} is not an encrypted key file`)
  }
  if (KeyFile.needsUpgrade(data)) {
    throw new ConfigError(`The key file ${key.file} uses weaker key derivation than the SDK's default`)
  }
  let pair: KeyPair
  try {
    pair = (await new KeyFile(password).decrypt(data)).getKeyPair(key.index)
  } catch {
    throw new ConfigError(`The key file ${key.file} does not open with the password in ${passwordFile}`)
  }
  if (pair.address.toString() !== key.address) {
    throw new ConfigError(`Account ${key.index} of the key file is ${pair.address}, not ${key.address}`)
  }
  return pair
}

// The gas that the budget spent, from the state file, or none yet.
export async function loadSpent(path: string): Promise<GasBudget["spent"]> {
  let text: string
  try {
    text = await readFile(path, "utf8")
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return []
    throw error
  }
  const { spent } = JSON.parse(text) as { spent: unknown }
  if (!Array.isArray(spent) || !spent.every((entry) => isInteger(entry?.at, 0) && isInteger(entry?.gas, 0))) {
    throw new ConfigError(`The budget state ${path} is malformed`)
  }
  return spent as GasBudget["spent"]
}

// Replaces the state file in one rename, so a crash leaves the old or the
// new state.
export function saveSpent(path: string, spent: GasBudget["spent"]): void {
  writeFileSync(`${path}.next`, JSON.stringify({ spent }) + "\n", { mode: 0o600 })
  renameSync(`${path}.next`, path)
}

// Hands one alert to the operator's command, which must exit with 0 within
// `timeoutMs`. A command still running then is killed.
export async function sendAlert(command: string[], alert: Alert, timeoutMs = ALERT_TIMEOUT_MS): Promise<void> {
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
      child.stdin.end(JSON.stringify(alert) + "\n")
    })
    if (timedOut) throw new Error(`The alert command did not finish in ${timeoutMs} ms`)
    if (code !== 0) throw new Error(`The alert command exited with ${code}`)
  } finally {
    clearTimeout(timer)
  }
}

// The alerts on their way to the operator's command, in order. One that the
// command does not take stays first and is tried again later, so a webhook
// that is down delays the alerts behind it but loses none of the last
// ALERT_BACKLOG.
export class AlertOutbox {
  readonly pending: Alert[] = []
  dropped = 0
  constructor(private readonly send: (alert: Alert) => Promise<void>, private readonly backlog = ALERT_BACKLOG) {}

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

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

// What the service starts with: its configuration, key, the vault's
// interface and the budget's spent gas. Any failure here is a ConfigError.
export async function prepare(configPath: string, env: NodeJS.ProcessEnv = process.env) {
  try {
    const config = parseConfig(await readFile(configPath, "utf8"))
    const key = await loadKey(config.key, env)
    const iface = parseInterface(JSON.parse(await readFile(config.vault.interface, "utf8")))
    const spent = await loadSpent(config.budget.state)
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
  const contractId = Hash.parse(contract)
  const firstCheckpoint = config.vault.firstCheckpoint ?? 0
  const plasmaLimit = BigInt(config.plasmaLimit)
  // An executor runs an input a few Momentums after Settlement has taken it.
  // A third of the checkpoint's delay leaves the operator the rest of it.
  const standstillAfter = BigInt(Math.ceil((config.vault.parameters ?? REGTEST).delay / 3))
  const budget: GasBudget = { limit: config.budget.gasPerDay, windowMs: DAY_MS, spent }

  Zenon.setChainID(config.zenon.chainId)
  Zenon.setNetworkID(config.zenon.chainId)
  const zenon = Zenon.getInstance()
  await zenon.initialize(config.zenon.node)
  // Where the vault's state comes from: the domain's gateway at the newest
  // batch that Settlement holds, or the one beside the operator's own
  // executor at that executor's newest batch. With both the relayer goes on
  // while either is down, and connects to it once it answers.
  interface Source {
    gateway: GatewayClient
    contracts: ContractsProfile
    tag: "latest" | "pending"
  }
  const beside = config.zenon.executor !== undefined
  const sources = new Map<Source["tag"], Source>()
  const source = async (tag: Source["tag"]): Promise<Source> => {
    const known = sources.get(tag)
    if (known !== undefined) return known
    const gateway = await GatewayClient.connect(tag === "latest" ? config.zenon.gateway : config.zenon.executor ?? "", {
      settlement: nodeSettlementSource(zenon.ledger), sends: nodeSendSource(zenon.ledger),
    })
    const contracts = await gateway.contracts(config.zenon.domainId)
    if (config.storageAlert !== undefined && !contracts.features.storageQuota) {
      throw new ConfigError(`Domain ${config.zenon.domainId} keeps no storage quotas, so the storage alert cannot apply`)
    }
    const connected: Source = { gateway, contracts, tag }
    sources.set(tag, connected)
    return connected
  }
  const reached = await Promise.allSettled([source("latest"), ...(beside ? [source("pending")] : [])])
  const faults = reached.flatMap((result) => result.status === "rejected" ? [result.reason as unknown] : [])
  const wrong = faults.find((fault) => fault instanceof ConfigError)
  if (wrong !== undefined || faults.length === reached.length) throw wrong ?? faults[0]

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

  const retried = async <T>(read: () => Promise<T>): Promise<T> => {
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await read()
      } catch (error) {
        if (attempt === READ_ATTEMPTS || !passes(error)) throw error
        await new Promise((resolve) => setTimeout(resolve, POLL_MS))
      }
    }
  }
  // A storage leaf of the vault, proven against the root of the batch `at`,
  // with the batch and the root that it was read at.
  const leaf = async (source: Source, name: string, keys: number[], at: Tag) => {
    const key = hex(zenoSelectorV1.storageKey(iface, name, keys))
    const own = source.tag === "pending"
    const { result, ...where } = proven(await retried(() => source.contracts.storage(contract, key, at)), 1, name, own)
    return { value: result.value, ...where }
  }
  // The vault's storage quota, proven against the batch's root through five
  // leaves: the contract's code hash, source code hash, upgrade policy, owner
  // and quota.
  const quota = async (source: Source, at: Tag): Promise<VaultView["quota"]> => {
    const { contracts } = source
    if (!contracts.features.storageQuota) return undefined
    const own = source.tag === "pending"
    const { result } = proven(await retried(() => contracts.contract(contract, at)), 5, "the quota", own)
    if (result.quota === null) throw new Error(`No contract holds code at ${contract}`)
    return { purchased: Number(result.quota.purchased), used: Number(result.quota.used) }
  }
  const momentum = async () => BigInt((await zenon.ledger.getFrontierMomentum()).height)
  const settled = async (): Promise<{ domain: DomainView; received: bigint }> => {
    const api = zenon.embedded.settlement
    const [info, pauses] = await Promise.all([api.getDomainInfo(config.zenon.domainId), api.getPauseState()])
    if (info === null) throw new Error(`Settlement has no domain ${config.zenon.domainId}`)
    return { domain: domainView(info, pauses.global), received: BigInt(info.receivedInputCount) }
  }
  // Every leaf of one view comes from the batch of its first read, so a call
  // that the executor includes between the reads cannot mix two states.
  const viewOf = async (tag: Source["tag"]): Promise<StateRead> => {
    const from = await source(tag)
    const first = await leaf(from, "checkpoint_fields", [], tag)
    const at = first.batch
    const read = async (name: string, keys: number[] = []) => {
      const { value, root } = await leaf(from, name, keys, at)
      if (root !== first.root) throw new RecutError(`Batch ${at} changed while the vault was read`)
      return value
    }
    const fields = first.value
    const checkpoint = checkpointHeight(fields, firstCheckpoint)
    const stored = await read("checkpoint_hash")
    const bestHash = await read("best_hash")
    const bestWork = await read("best_work")
    const bits = await read("proposed")
    // Written with the first best tip.
    const late = await read("late")
    const proposals: Proposal[] = []
    if (bits !== null) {
      const set = BigInt(`0x${bits}`)
      for (let offset = 0; offset < 48; offset += 1) {
        if (((set >> BigInt(offset)) & 1n) === 0n) continue
        const height = checkpoint + 1 + offset
        const hash = await read("proposal_hashes", [height])
        const proposedAt = await read("proposal_momentums", [height])
        if (hash === null || proposedAt === null) throw new Error(`The proposal at ${height} is incomplete`)
        proposals.push({ height, hash, momentum: BigInt(`0x${proposedAt}`) })
      }
      if (set >> 48n !== 0n) throw new Error("A proposal lies more than 48 blocks above the checkpoint")
    }
    const bought = await quota(from, at)
    const answer = await retried(() => from.gateway.getBatch(config.zenon.domainId, at))
    const batch = "unverified" in answer ? answer.unverified : { ...answer.unproven, postStateRoot: answer.postStateRoot }
    if (batch.postStateRoot !== first.root) throw new RecutError(`Batch ${at} changed while the vault was read`)
    const view = {
      ...(bought === undefined ? {} : { quota: bought }),
      checkpoint, checkpointHash: stored, bestHash, bestWork, proposals,
      ...(late === null ? {} : { late: BigInt(`0x${late}`) }), momentum: await momentum(),
    }
    return { view, inputs: batch.lastInputSeq + 1n }
  }
  const standstill = new Standstill()
  const view = async (): Promise<VaultView> => {
    const { domain, received } = await settled()
    const about = { domain, account: await account() }
    if (!beside) return { ...(await viewOf("latest")).view, ...about }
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
  // Once published, a block is waited for even when the service is told to
  // stop, so a call's record is complete.
  const settle = async <T>(what: string, poll: () => Promise<T | undefined>): Promise<T> => {
    const deadline = Date.now() + RECEIPT_TIMEOUT_MS
    for (;;) {
      const value = await poll()
      if (value !== undefined) return value
      if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${what}`)
      await new Promise((resolve) => setTimeout(resolve, POLL_MS))
    }
  }
  // Waits while the account's unconfirmed blocks use the plasma that this one
  // needs; a Momentum later it is back. A block for which the fused QSR never
  // suffices goes on without waiting and does the proof of work for the rest,
  // which takes many minutes for one with 8 or 15 KiB.
  const plasma = async (tx: AccountBlockTemplate): Promise<void> => {
    const block = new GetRequiredPowParam(key.address, tx.blockType, tx.toAddress, tx.data)
    await settle("the plasma of the blocks before", async () => {
      const { requiredDifficulty } = await zenon.embedded.plasma.getRequiredPoWForAccountBlock(block)
      if (requiredDifficulty === 0) return true
      const { currentPlasma, maxPlasma } = await zenon.embedded.plasma.get(key.address)
      return currentPlasma >= maxPlasma || undefined
    })
  }
  // Publishes a block of the relayer's account and returns its hash once the
  // node holds it, so that the next block follows it.
  const publish = async (tx: AccountBlockTemplate): Promise<Hash> => {
    await plasma(tx)
    const prepared = await zenon.prepareBlock(tx, key)
    await zenon.ledger.publishRawTransaction(prepared)
    await settle(`the node to hold ${prepared.hash}`, async () =>
      (await zenon.ledger.getAccountBlockByHash(prepared.hash)) ?? undefined)
    return prepared.hash
  }
  // What the account can pay with. While its ZNN is short, the service
  // receives the ZNN that was sent to it, since only this process should
  // extend the account's chain. A payment below the price of one call would
  // cost it plasma for next to nothing, and anybody can send many.
  const longest = new Uint8Array(callBytes((config.vault.parameters ?? REGTEST).maxHeaders))
  const account = async (): Promise<AccountView> => {
    const api = zenon.embedded.settlement
    const [prices, info, { maxPlasma }] = await Promise.all([
      api.getPeripheryConfig(), zenon.ledger.getAccountInfoByAddress(key.address), zenon.embedded.plasma.get(key.address),
    ])
    const address = key.address.toString()
    let znn = info?.balanceInfoMap[ZNN_ZTS.toString()]?.balance ?? 0n
    if (longest.length <= settlement.MaxCallPayload) {
      const { data } = api.callL2(config.zenon.domainId, contractId, plasmaLimit, longest)
      return { address, znn, price: 0n, plasma: maxPlasma, block: settlement.sendPlasma(data.length) }
    }
    if (prices === null) throw new Error("Settlement names no price for a payload in chunks")
    const plan = settlement.planChunkedInput(longest, { znnPerByteOfPayload: prices.znnPerByteOfPayload }, maxPlasma)
    const wanted = CALLS_AHEAD * plan.fee
    for (let page = 0; znn < wanted && page < PAYMENT_PAGES; page += 1) {
      const { list, more } = await zenon.ledger.getUnreceivedBlocksByAddress(key.address, page)
      for (const payment of list) {
        const amount = BigInt(payment.amount.toString())
        if (znn >= wanted || payment.tokenStandard.toString() !== ZNN_ZTS.toString() || amount < plan.fee) continue
        await publish(AccountBlockTemplate.receive(payment.hash))
        znn += amount
      }
      if (!more) break
    }
    return { address, znn, price: plan.fee, plasma: maxPlasma, block: plan.maxChunkPlasma }
  }
  // Publishes the send that makes `data` an input of the domain. Settlement
  // takes a longer payload in chunks and keeps them under its hash for about
  // eight hours. It receives the blocks of one account in their order, so they
  // need not wait for each other, and the chunks that it holds are the first
  // ones: a round after one that failed sends only the rest. The finalize pays
  // the payload's fee in ZNN.
  const publishCall = async (data: Uint8Array): Promise<Hash> => {
    const api = zenon.embedded.settlement
    const { domainId } = config.zenon
    if (data.length <= settlement.MaxCallPayload) return await publish(api.callL2(domainId, contractId, plasmaLimit, data))
    const prices = await api.getPeripheryConfig()
    if (prices === null) throw new Error("Settlement names no price for a payload in chunks")
    const plan = settlement.planChunkedInput(data, { znnPerByteOfPayload: prices.znnPerByteOfPayload }, 0)
    const record = await api.getChunkedInputRecord(domainId, key.address, plan.payloadHash)
    const live = record !== null && !record.isExpired
    if (!live) {
      await publish(api.chunkedInputStart(domainId, contractId, plasmaLimit, plan.payloadHash, plan.totalSize, plan.chunkCount))
    }
    for (const chunk of plan.chunks.slice(live ? record.receivedCount : 0)) {
      await publish(api.chunkedInputChunk(domainId, plan.payloadHash, chunk.index, chunk.chunkHash, chunk.data))
    }
    return await publish(api.chunkedInputFinalize(domainId, plan.payloadHash, plan.fee))
  }
  // Sends the call, requires Settlement to accept it, and returns its receipt
  // once the executor has included it.
  const submit = async (decision: Decision): Promise<number> => {
    if (decision.method === null || decision.evidence === null) throw new Error(`No call for ${decision.action}`)
    const data = interfaceEncoderFor(iface.encoding).encodeCall(iface, decision.method, [Buffer.from(decision.evidence, "hex")])
    const hash = await publishCall(data)
    const receive = await settle(`the receive of ${hash}`, async () =>
      (await zenon.ledger.getAccountBlockByHash(hash))?.pairedAccountBlock ?? undefined)
    const confirmed = await settle(`the confirmation of ${receive.hash}`, async () => {
      const block = await zenon.ledger.getAccountBlockByHash(receive.hash)
      return block?.confirmationDetail ? block : undefined
    })
    // Settlement writes 1 as the receive block's data when it accepts a call.
    const accepted = Buffer.from(confirmed.data)
    if (!(accepted.length === 8 && accepted.readBigUInt64BE() === 1n)) throw new Error(`Settlement rejected ${hash}`)
    // The own executor's receipt counts as soon as it has run the call.
    // Otherwise the client checks the receipt against the batch that
    // Settlement holds, and says so once it holds one.
    const receipt = await settle(`the receipt of ${hash}`, async (): Promise<ReceiptResult | undefined> => {
      const own = beside
        ? await source("pending").then(({ gateway }) => gateway.getReceipt(hash.toString())).catch(() => undefined)
        : undefined
      if (own !== undefined) return own.unverified
      try {
        const { gateway } = await source("latest")
        const { unverified: answer } = await gateway.getReceipt(hash.toString())
        return answer.tag !== "pending" && await gateway.verifyReceipt(hash.toString(), answer) ? answer : undefined
      } catch (error) {
        // Beside an own executor the relayer can do without the domain's
        // gateway.
        if (beside || passes(error)) return undefined
        throw error
      }
    })
    if (receipt.receipt.contractId !== contract) throw new Error(`The receipt of ${hash} is another contract's`)
    const record: CallRecord = {
      method: decision.method, caller: key.address.toString(), evidenceBytes: decision.evidence.length / 2,
      payloadBytes: data.length, status: receipt.receipt.status, abortCode: receipt.receipt.abortCode,
      returnData: receipt.returnData, gasUsed: Number(receipt.receipt.gasUsed),
      globalInputIndex: Number(receipt.globalInputIndex), batchId: Number(receipt.batchId), sendHash: hash.toString(),
    }
    console.log("SPV_RELAYER_CALL", JSON.stringify(record))
    // A reverted call still spent its gas, which the loop counts.
    if (record.status !== "SUCCESS") throw new RevertedCall(decision.method, record.status, record.abortCode, record.gasUsed)
    return record.gasUsed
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
  const io: RelayerIO = {
    // Each round first tries the alerts that are still pending.
    view: async () => {
      if (outbox.pending.length > 0) await deliver()
      return await view()
    },
    decide, submit,
    waitForMomentum: async (at, timeoutMs) => {
      const deadline = Date.now() + timeoutMs
      for (;;) {
        if (await momentum() >= at) return true
        const left = deadline - Date.now()
        if (left <= 0 || stopping) return false
        await pause(Math.min(POLL_MS, left))
      }
    },
    sleep: pause,
    // The budget's state is saved after each round, before the round is
    // reported, so a restart keeps every call that a reported round made.
    log: (round: Round) => {
      saveSpent(config.budget.state, budget.spent)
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
    keepRunning: true, until: () => false, stopped: () => stopping, storageAlert: config.storageAlert,
  })
  saveSpent(config.budget.state, budget.spent)
  for (const { gateway } of sources.values()) gateway.close()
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
