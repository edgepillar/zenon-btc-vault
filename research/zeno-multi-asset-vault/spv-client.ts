// What the vault's programs share: the common parts of their configuration,
// the key that they sign with, reads of the vault's state that are proven
// against a batch's root, and calls with their receipts. The standing relayer
// (spv-relayer-service.ts) and the owner's programs (spv-owner.ts) use it.
import { execFile } from "node:child_process"
import { readFile, stat } from "node:fs/promises"
import { join } from "node:path"
import { promisify } from "node:util"
import {
  GatewayClient, GatewayVerificationError, interfaceEncoderFor, nodeSendSource, nodeSettlementSource, NotFoundError, parseInterface,
  StaleAnswerError, zenoSelectorV1, type ContractsProfile, type ReadAnswer, type ReceiptResult, type RootChecked, type Tag,
} from "zeno-client"
import {
  EMPTY_HASH, Hash, KeyFile, settlement, SETTLEMENT_ADDRESS, Zenon, type AccountBlockTemplate, type KeyFileEncryptedData, type KeyPair,
  type SettlementDomainInfo, type SettlementPauseState, type SettlementTimeChallenge, type TokenStandard,
} from "znn-typescript-sdk"
import { accountNode, AccountPublisher, type AccountNode } from "./spv-account.js"
import { reasonOf, RevertedCall, type DomainView } from "./spv-relayer.js"

export const run = promisify(execFile)
export const POLL_MS = 2_000
const RECEIPT_TIMEOUT_MS = 10 * 60 * 1000
// For how long a node may not answer while Settlement takes a call.
export const SILENT_MS = 60_000
// How many of the account's blocks a page of them has. The newest call is
// mostly on the first one.
const BLOCKS = 100
// How many Momentums deep Settlement's receive of a call has to lie before
// that counts as one that stays. A longer chain can replace the newest
// Momentums. Settlement may then receive the call again behind other inputs.
export const STAYS = 6
// How many of Settlement's batches a page of them has.
const BATCHES = 50
// How old a node's newest Momentum may be. The network makes one every ten seconds.
const OLD_MS = 10 * 60 * 1000
// How often a read is tried while the gateway and the node are a batch
// apart, which passes. Together that is for two Momentums. A gateway shows a
// batch as finalized some three Momentums after Settlement, so those reads
// go on for five.
export const READ_ATTEMPTS = 10
const FINALIZED_ATTEMPTS = 25
// For how long a program uses one client of a gateway. As long as such a client
// lives, `zeno-client` keeps the roots of every batch that it has read, and they
// keep the pieces of Node's buffer pool in which they lie, 16 KB for a batch. A
// relayer that finds a new batch every minute would grow by 23 MB a day.
const SOURCE_MS = 60 * 60 * 1000
// The exit status for what a program cannot start with, sysexits.h's
// EX_CONFIG.
export const EXIT_CONFIG = 78

// A configuration, key, interface or state that a program cannot start with.
export class ConfigError extends Error {}

export type Interface = ReturnType<typeof parseInterface>
type Args = Parameters<ReturnType<typeof interfaceEncoderFor>["encodeCall"]>[2]

export interface ZenonConfig {
  // executor is the gateway beside the operator's own executor, if there is
  // one. Its state is ahead of Settlement's by the batches that nobody has
  // settled yet, so the program sees a call soon after Settlement received
  // it, also while the domain's executor is down. The pillarName in that
  // executor's configuration must be none that settles the domain's batches:
  // it halts where its own pillar settled a batch that it had cut otherwise.
  node: string
  gateway: string
  executor?: string
  chainId: number
  domainId: number
}

export interface KeyConfig {
  // An encrypted key file in the Zenon wallet's format, its password, the
  // account index and the address that index must derive. The password is in
  // a file that only its owner can read, or in the systemd credential that
  // passwordCredential names.
  file: string
  passwordFile?: string
  passwordCredential?: string
  index: number
  address: string
}

export interface NodeConfig {
  rpcPort: number
  cookie: string
}

// What a program prints about each call that it makes, in the devnet flow's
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

export const isInteger = (value: unknown, least: number): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= least
export const isText = (value: unknown): value is string => typeof value === "string" && value.length > 0
export const message = reasonOf
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")

// Where a program finds the vault, and what decides its steps.
export interface PlaceConfig {
  zenon: ZenonConfig
  vault: { contract: string; interface: string; firstCheckpoint?: number }
  repository: string
}

// Checks the parts of a configuration that every program has.
export function checkPlace({ zenon, vault, repository }: PlaceConfig, fail: (message: string) => never): void {
  if (!zenon || !isText(zenon.node) || !isText(zenon.gateway)) fail("needs the Zenon node and gateway URLs")
  if (zenon.executor !== undefined && !isText(zenon.executor)) fail("needs the URL of the gateway beside its own executor")
  if (![zenon.gateway, zenon.executor ?? zenon.gateway].every((url) => /^https?:/i.test(url))) {
    fail("needs a gateway's URL with http or https, since a WebSocket to one never opens again once it has closed")
  }
  if (!isInteger(zenon.chainId, 1) || !isInteger(zenon.domainId, 0)) fail("needs a chain ID and a domain ID")
  if (!vault || !/^[0-9a-f]{64}$/.test(vault.contract) || !isText(vault.interface)) {
    fail("needs the vault's contract ID in hex and its interface file")
  }
  if (vault.firstCheckpoint !== undefined && !(isInteger(vault.firstCheckpoint, 0) && vault.firstCheckpoint <= 0xffff_ffff)) {
    fail("needs the height of the vault's first checkpoint as a whole number of blocks")
  }
  if (!isText(repository)) fail("needs the repository")
}

// The same with the key of a program that calls the vault.
export function checkCommon(config: PlaceConfig & { key: KeyConfig }, fail: (message: string) => never): void {
  checkPlace(config, fail)
  checkKey(config.key, fail)
}

export function checkKey(key: KeyConfig, fail: (message: string) => never): void {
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
}

export function checkNode(node: NodeConfig, fail: (message: string) => never): void {
  if (!isInteger(node?.rpcPort, 1) || node.rpcPort > 65_535 || !isText(node.cookie)) {
    fail("needs each Bitcoin node's RPC port and cookie file")
  }
}

// The file that holds the key's password: its password file, or its
// credential in the directory where systemd places the service's
// credentials.
export function passwordPath(key: KeyConfig, env: NodeJS.ProcessEnv = process.env): string {
  if (key.passwordFile !== undefined) return key.passwordFile
  const directory = env.CREDENTIALS_DIRECTORY
  if (!directory) {
    throw new ConfigError(`The password credential ${key.passwordCredential} needs CREDENTIALS_DIRECTORY, which systemd sets`)
  }
  return join(directory, key.passwordCredential ?? "")
}

// The program's key, decrypted from its key file. A password file must not
// be readable by its group or others, and a credential not by others:
// systemd lets the service's user read its credential through an ACL, whose
// mask shows as the group's bits. The key file must use at least the SDK's
// default key derivation.
export async function loadKey(key: KeyConfig, env: NodeJS.ProcessEnv = process.env): Promise<KeyPair> {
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

// The errors that a read has given up on. A read can be a part of another one,
// which then does not start all over for the same reason.
const givenUp = new WeakSet<object>()

export async function retried<T>(read: () => Promise<T>, attempts = READ_ATTEMPTS): Promise<T> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await read()
    } catch (error) {
      if (!passes(error) || givenUp.has(error as object)) throw error
      if (attempt === attempts) {
        givenUp.add(error as object)
        throw error
      }
      await new Promise((resolve) => setTimeout(resolve, POLL_MS))
    }
  }
}

// Keeps what `make` gives for `ms`, and makes it anew after that. While it cannot,
// the last one has to do.
export function renewed<T>(make: () => Promise<T>, ms: number, now = () => performance.now()): () => Promise<T> {
  let kept: { value: T; until: number } | undefined
  return async () => {
    if (kept !== undefined && now() < kept.until) return kept.value
    try {
      const value = await make()
      kept = { value, until: now() + ms }
    } catch (error) {
      if (kept === undefined) throw error
    }
    return kept.value
  }
}

// What `awaited` throws once it has waited for long enough.
export class TimedOut extends Error {}

// Tries `poll` again until it gives a value, or throws after a while. It is for
// a call that is already out: a node or a gateway that does not answer says
// nothing about it, so that ends the wait only after `silentMs`. A check that
// fails ends it at once.
export async function awaited<T>(
  what: string, poll: () => Promise<T | undefined>, options: { timeoutMs?: number; silentMs?: number; pollMs?: number } = {},
): Promise<T> {
  const { timeoutMs = RECEIPT_TIMEOUT_MS, silentMs = timeoutMs, pollMs = POLL_MS } = options
  const start = Date.now()
  let silent: { since: number; error: unknown } | undefined
  for (;;) {
    try {
      const value = await poll()
      if (value !== undefined) return value
      silent = undefined
    } catch (error) {
      if (error instanceof GatewayVerificationError && !passes(error)) throw error
      silent = { since: silent?.since ?? Date.now(), error }
    }
    const now = Date.now()
    if (now - start >= timeoutMs || silent !== undefined && now - silent.since >= silentMs) {
      throw new TimedOut(`Timed out waiting for ${what}${silent === undefined ? "" : `: ${message(silent.error)}`}`)
    }
    await new Promise((resolve) => setTimeout(resolve, pollMs))
  }
}

// Once published, a block is waited for even when the program is told to stop,
// so a call's record is complete, and also while the node starts anew.
export const settle = async <T>(what: string, poll: () => Promise<T | undefined>) => await awaited(what, poll, { silentMs: SILENT_MS })

// The payments that wait for an account to receive them, from up to `pages` of
// the node's pages. The node lists them in the order of their hashes, so anybody
// can push one off the first page with many small ones. Its `count` is what it
// has found so far, and its `more` says that it has stopped looking, not that
// there is another page. Each payment that is received makes the list shorter,
// so all of it is read before. One that comes in meanwhile makes it longer and
// can move another to the next page, where the program finds that one again.
export async function waiting<P extends { hash: { toString(): string } }>(
  page: (index: number) => Promise<{ list: P[]; count: number; more: boolean }>, pages: number,
): Promise<P[]> {
  const found = new Map<string, P>()
  for (let index = 0, read = 0; index < pages; index += 1) {
    const { list, count, more } = await page(index)
    for (const payment of list) found.set(payment.hash.toString(), payment)
    read += list.length
    if (list.length === 0 || !more && read >= count) break
  }
  return [...found.values()]
}

// The height of a node's newest Momentum. A node that has lost its network goes
// on to answer, and its Momentum stands. A program would then wait for one that
// never comes and tell nobody. A node that still catches up shows an account and
// a domain as they were long ago, or not at all. The age is by this machine's
// clock, and one that is late would hide it.
export function current({ height, timestamp }: { height: number; timestamp: number }, now = Date.now()): bigint {
  const age = now - 1_000 * timestamp
  const minutes = Math.floor(Math.abs(age) / 60_000)
  if (age >= OLD_MS) {
    throw new Error(`The Zenon node has seen no Momentum for ${minutes} minutes. It has lost its network, or still catches up with it, ` +
      "or this machine's clock is wrong")
  }
  if (age <= -OLD_MS) throw new Error(`This machine's clock is wrong: the newest Momentum lies ${minutes} minutes ahead of it`)
  return BigInt(height)
}

// What tells whether a node is up to date.
export interface Chain {
  ledger: { getFrontierMomentum(): Promise<{ height: number; timestamp: number }> }
  embedded: { spork: { getAll(): Promise<{ list: { name: string; activated: boolean; enforcementHeight: number }[] }> } }
}

// The same from the node itself. The network changes its rules with a spork, at a
// Momentum that the chain names shortly before. A node whose version does not
// know the spork stands right below that Momentum for good and goes on to answer,
// so neither its peers nor the clock are to blame then.
export async function frontier(node: Chain, now = Date.now()): Promise<bigint> {
  const momentum = await node.ledger.getFrontierMomentum()
  try {
    return current(momentum, now)
  } catch (error) {
    const { list } = await node.embedded.spork.getAll().catch(() => ({ list: [] }))
    const spork = list.find(({ activated, enforcementHeight }) => activated && enforcementHeight === momentum.height + 1)
    if (spork === undefined) throw error
    throw new Error(`The Zenon node stands at Momentum ${momentum.height}, since the network has gone on with the spork "${spork.name}", ` +
      "which this version of the node does not know. Install a newer one")
  }
}

// What Settlement says about the domain, from its record and the pause for
// all domains at the node's frontier. A submit pause refuses every input, and a
// relay pause every payment out of the domain. Each ends by itself, unless the
// administrator lifts it before. A paused status has no end of its own, and
// refuses deposits and payloads in chunks but not a call without a deposit that
// fits one send.
export function domainView(
  info: Pick<SettlementDomainInfo, "status" | "backlogSinceHeight" | "pauseState">, all: SettlementPauseState | null,
): DomainView {
  const pauses = [all, info.pauseState]
  const unpaid = pauses.flatMap((pause) => pause?.relayPaused ? [pause.relayEndHeight] : [])
  const view: DomainView = {
    ...(info.backlogSinceHeight === 0 ? {} : { waitingSince: BigInt(info.backlogSinceHeight) }),
    ...(unpaid.length === 0 ? {} : { unpaid: BigInt(Math.max(...unpaid)) }),
  }
  const ends = pauses.flatMap((pause) => pause?.submitPaused ? [pause.submitEndHeight] : [])
  if (ends.length > 0) {
    const until = BigInt(Math.max(...ends))
    return { ...view, closed: { reason: `submissions are paused until Momentum ${until} at the latest`, until } }
  }
  if (info.status !== settlement.DomainStatus.ACTIVE) {
    return { ...view, closed: { reason: "the domain's status is paused", short: true } }
  }
  return view
}

// A change of the domain's runtime that Settlement's administrator has announced:
// the first Momentum at which it can go into force, and the hash under which
// Settlement keeps its parameters.
export interface RuntimeChange {
  at: number
  hash: string
}

// The one that waits among everything that the administrator has announced. It
// can lapse, and the node goes on to list it then.
export function runtimeChange(
  waiting: Pick<SettlementTimeChallenge, "methodName" | "isExpired" | "dueHeight" | "paramsHash">[], domainId: number,
): RuntimeChange | undefined {
  const found = waiting.find(({ methodName, isExpired }) => methodName === `RegisterDomain/${domainId}` && !isExpired)
  return found && { at: found.dueHeight, hash: found.paramsHash.toString() }
}

export const unpaying = (until: bigint | string): string => `Settlement pays nothing out until Momentum ${until} at the latest`

export const changing = ({ at, hash }: RuntimeChange): string =>
  `The domain's runtime changes at Momentum ${at} at the earliest, as announced under the hash ${hash}`

// The vault's checkpoint height from its stored checkpoint fields, whose
// first four bytes hold it. Until a finalization stores them, the vault is
// at its constant first checkpoint.
export function checkpointHeight(fields: string | null, firstCheckpoint = 0): number {
  return fields === null ? firstCheckpoint : Buffer.from(fields, "hex").readUInt32BE(0)
}

// Where the vault's state comes from: the domain's gateway at the newest
// batch that Settlement holds, or the one beside the operator's own executor
// at that executor's newest batch.
export interface Source {
  gateway: GatewayClient
  contracts: ContractsProfile
  tag: "latest" | "pending"
}

// The storage of the vault at one batch.
export interface Snapshot {
  // A leaf's value in hex, or null for one that is not there. A name that starts
  // with 0x is the leaf's own key in hex, for a leaf that the vault's interface
  // does not name.
  leaf(name: string, keys?: Args): Promise<string | null>
  // The storage quota in bytes, where the domain keeps one.
  quota(): Promise<{ purchased: number; used: number } | undefined>
  // How many of the domain's inputs led to this state. Two executors can cut
  // the same inputs into other batches, so a batch's number does not tell
  // which of their states is newer.
  inputs(): Promise<bigint>
  // Whether an input of the domain lies so many Momentums deep: Settlement took
  // its batch as long ago, on the chain that the node follows now. That chain
  // also has to hold this state's batch, unless the state comes from the
  // operator's own executor, which can be ahead of Settlement.
  lies(input: bigint, deep: number): Promise<boolean>
}

export interface ClientOptions {
  zenon: ZenonConfig
  contract: string
  iface: Interface
  // A program without a key and a limit for its calls only reads.
  key?: KeyPair
  plasmaLimit?: bigint
  // Whether the caller cannot do without the domain's storage quotas.
  needsQuota?: boolean
}

// What a call hands over to the vault.
export interface Attached {
  token: TokenStandard
  amount: bigint
}

export class VaultClient {
  readonly zenon = Zenon.getInstance()
  readonly options: ClientOptions
  // Whether the operator runs an executor beside this program.
  readonly beside: boolean
  private readonly contractId: Hash
  private readonly open = new Map<Source["tag"], Source>()
  private readonly sources: Record<Source["tag"], () => Promise<Source>>
  // The account's last block as `newest` or `handedOver` has seen it. The next
  // block that this client publishes goes right after it or not at all.
  private last?: Hash
  private readonly signer?: { key: KeyPair; plasmaLimit: bigint; account: AccountNode; publisher: AccountPublisher }

  private constructor(options: ClientOptions) {
    this.options = options
    this.contractId = Hash.parse(options.contract)
    this.beside = options.zenon.executor !== undefined
    const kept = (tag: Source["tag"]) => renewed(async () => await this.connected(tag), SOURCE_MS)
    this.sources = { latest: kept("latest"), pending: kept("pending") }
    const { key, plasmaLimit } = options
    if (key !== undefined && plasmaLimit !== undefined) {
      const account = accountNode(this.zenon, key)
      this.signer = { key, plasmaLimit, account, publisher: new AccountPublisher(account, key, settle) }
    }
  }

  private get caller() {
    if (this.signer === undefined) throw new Error("This program has no key to call the vault with")
    return this.signer
  }

  // Connects to the node and to one gateway at least. A program with an
  // executor of its operator's own goes on while either is down, and connects
  // to it once it answers.
  static async connect(options: ClientOptions): Promise<VaultClient> {
    Zenon.setChainID(options.zenon.chainId)
    Zenon.setNetworkID(options.zenon.chainId)
    const client = new VaultClient(options)
    await client.zenon.initialize(options.zenon.node).catch((error: unknown) => {
      throw new Error(`The Zenon node does not answer: ${message(error)}`)
    })
    const reached = await Promise.allSettled([client.source("latest"), ...(client.beside ? [client.source("pending")] : [])])
    const faults = reached.flatMap((result) => result.status === "rejected" ? [result.reason as unknown] : [])
    const wrong = faults.find((fault) => fault instanceof ConfigError)
    if (wrong !== undefined || faults.length === reached.length) throw wrong ?? faults[0]
    return client
  }

  close(): void {
    for (const { gateway } of this.open.values()) gateway.close()
  }

  async source(tag: Source["tag"]): Promise<Source> {
    return await this.sources[tag]()
  }

  private async connected(tag: Source["tag"]): Promise<Source> {
    const { zenon: { gateway: url, executor, domainId }, needsQuota } = this.options
    const { ledger } = this.zenon
    const gateway = await GatewayClient.connect(tag === "latest" ? url : executor ?? "", {
      settlement: nodeSettlementSource(ledger), sends: nodeSendSource(ledger),
    })
    const contracts = await gateway.contracts(domainId)
    if (needsQuota && !contracts.features.storageQuota) {
      throw new ConfigError(`Domain ${domainId} keeps no storage quotas, so the storage alert cannot apply`)
    }
    const connected: Source = { gateway, contracts, tag }
    this.open.set(tag, connected)
    return connected
  }

  async momentum(): Promise<bigint> {
    return await frontier(this.zenon)
  }

  // Settlement's word on the domain, and how many inputs it has taken.
  async domain(): Promise<{ domain: DomainView; received: bigint }> {
    const { domainId } = this.options.zenon
    const api = this.zenon.embedded.settlement
    const [info, pauses] = await Promise.all([api.getDomainInfo(domainId), api.getPauseState()])
    if (info === null) throw new Error(`Settlement has no domain ${domainId}`)
    return { domain: domainView(info, pauses.global), received: BigInt(info.receivedInputCount) }
  }

  // The change of the domain's runtime that waits, if there is one.
  async change(): Promise<RuntimeChange | undefined> {
    const { list } = await this.zenon.embedded.settlement.getTimeChallengesInfo()
    return runtimeChange(list, this.options.zenon.domainId)
  }

  // Opens the vault's storage at the newest batch of a source, which the first
  // leaf fixes. Every other read comes from that batch, so a call that the
  // executor includes between the reads cannot mix two states. A leaf is
  // proven against the batch's root. With `finalized` it is the newest batch that
  // Settlement has finalized, from which it also pays withdrawals.
  async snapshot(tag: Source["tag"] | "finalized", first: string): Promise<Snapshot> {
    const { contract, iface, zenon: { domainId } } = this.options
    // Settlement's word on a batch comes from the node, so a node that lags proves nothing.
    await this.momentum()
    const own = tag === "pending"
    const attempts = tag === "finalized" ? FINALIZED_ATTEMPTS : READ_ATTEMPTS
    const { gateway, contracts } = await this.source(own ? tag : "latest")
    const read = async (name: string, keys: Args, at: Tag) => {
      const key = name.startsWith("0x") ? name.slice(2) : hex(zenoSelectorV1.storageKey(iface, name, keys))
      const { result, ...where } = proven(await retried(() => contracts.storage(contract, key, at), attempts), 1, name, own)
      return { value: result.value, ...where }
    }
    const opened = await read(first, [], tag)
    const at = opened.batch
    const same = (root: string) => {
      if (root !== opened.root) throw new RecutError(`Batch ${at} changed while the vault was read`)
    }
    return {
      leaf: async (name, keys = []) => {
        if (name === first && keys.length === 0) return opened.value
        const { value, root } = await read(name, keys, at)
        same(root)
        return value
      },
      // Five leaves prove it: the contract's code hash, source code hash,
      // upgrade policy, owner and quota.
      quota: async () => {
        if (!contracts.features.storageQuota) return undefined
        const { result, root } = proven(await retried(() => contracts.contract(contract, at)), 5, "the quota", own)
        same(root)
        if (result.quota === null) throw new Error(`No contract holds code at ${contract}`)
        return { purchased: Number(result.quota.purchased), used: Number(result.quota.used) }
      },
      inputs: async () => {
        const answer = await retried(() => gateway.getBatch(domainId, at))
        const batch = "unverified" in answer ? answer.unverified : { ...answer.unproven, postStateRoot: answer.postStateRoot }
        same(batch.postStateRoot)
        return batch.lastInputSeq + 1n
      },
      lies: async (input, deep) => {
        const { settlement: api } = this.zenon.embedded
        const old = Number(await this.momentum()) - deep
        // The node's own word, since the gateway's client keeps the root of a
        // batch that Settlement has finalized, and would not see it go.
        if (!own) same((await api.getBatch(domainId, Number(at)))?.postStateRoot.toString() ?? "")
        // The newest batches come first.
        for (let page = 0; ; page += 1) {
          const { list } = await api.getBatches(domainId, page, BATCHES)
          for (const { firstInputSeq, lastInputSeq, submittedAtHeight } of list) {
            if (submittedAtHeight <= old) return input <= BigInt(lastInputSeq)
            if (input >= BigInt(firstInputSeq)) return false
          }
          if (list.length === 0) return false
        }
      },
    }
  }

  // The hash of the contract's module as it was deployed, and whether nobody
  // can change it, proven like the state.
  async module(): Promise<{ codeHash: string | null; immutable: boolean }> {
    await this.momentum()
    const { result } = await this.either(async ({ contracts, tag }) =>
      proven(await retried(() => contracts.contract(this.options.contract, tag)), 5, "the module", tag === "pending"))
    return { codeHash: result.sourceCodeHash, immutable: result.upgradePolicy === "IMMUTABLE" }
  }

  // The chain ID that the domain's gateway names.
  async chain(): Promise<string | null> {
    return await this.either(async ({ gateway }) => (await gateway.chainInfo(this.options.zenon.domainId)).unverified.chain_id)
  }

  // What the domain's gateway shows or, while it shows nothing, the gateway
  // beside the operator's own executor.
  private async either<T>(read: (source: Source) => Promise<T>): Promise<T> {
    try {
      return await read(await this.source("latest"))
    } catch (error) {
      if (!this.beside) throw error
      return await read(await this.source("pending"))
    }
  }

  // The account's blocks from the newest one on, as far as the caller goes. A
  // block that comes in meanwhile makes the next page begin with one that has
  // been there, and hides none.
  private async *blocks() {
    for (let page = 0; ; page += 1) {
      const { list } = await this.zenon.ledger.getAccountBlocksByPage(this.caller.key.address, page, BLOCKS)
      yield* list
      if (list.length < BLOCKS) return
    }
  }

  // The account's newest call to Settlement, if it has made one,
  // and whether Settlement has received it for good. A block that no Momentum
  // holds yet lands first.
  async newest(): Promise<{ hash: string; received: boolean } | undefined> {
    const { ledger } = this.zenon
    await this.caller.publisher.finish()
    let last: Hash | undefined
    let found: { hash: string; received: boolean } | undefined
    // However many payments the account has taken since, none may hide a call.
    for await (const { hash, toAddress, pairedAccountBlock } of this.blocks()) {
      last ??= hash
      if (toAddress.toString() !== SETTLEMENT_ADDRESS.toString()) continue
      const receive = pairedAccountBlock && await ledger.getAccountBlockByHash(pairedAccountBlock.hash)
      found = { hash: hash.toString(), received: (receive?.confirmationDetail?.numConfirmations ?? 0) >= STAYS }
      break
    }
    this.last = last ?? EMPTY_HASH
    return found
  }

  // What the account holds of a token. What somebody has sent it counts once
  // it has received that.
  async balance(token: TokenStandard): Promise<bigint> {
    const info = await this.zenon.ledger.getAccountInfoByAddress(this.caller.key.address)
    return info?.balanceInfoMap[token.toString()]?.balance ?? 0n
  }

  // How much of an asset the domain's contracts may pay out in one batch, and so
  // in one call. Settlement never lowers it. Without a configuration it is nothing.
  async mostPaid(asset: Hash): Promise<bigint> {
    const info = await this.zenon.embedded.settlement.getAssetInfo(this.options.zenon.domainId, asset)
    return info?.maxBatchWithdrawal ?? 0n
  }

  // Publishes a block of the program's account and returns its hash once a
  // Momentum holds it.
  async publish(tx: AccountBlockTemplate): Promise<Hash> {
    const { last } = this
    this.last = undefined
    return await this.caller.publisher.publish(tx, last)
  }

  // What the node asks for plasma at the moment, as a multiple of the lowest
  // price.
  async price(): Promise<number> {
    const { asked, base } = await this.caller.account.quote(this.template(new Uint8Array()))
    return asked / base
  }

  // The plasma that the QSR fused for the program's account gives, and what a
  // call that fits one send takes at the price of the moment.
  async plasma(method: string, args: Args): Promise<{ gives: number; takes: number }> {
    const { iface } = this.options
    const { account } = this.caller
    const data = interfaceEncoderFor(iface.encoding).encodeCall(iface, method, args)
    const [gives, { asked }] = await Promise.all([account.most(), account.quote(this.template(data))])
    return { gives, takes: asked }
  }

  // Publishes the send that makes `data` an input of the domain. Settlement
  // takes a longer payload in chunks and keeps them under its hash for about
  // eight hours, so a try after one that failed sends only the rest. The
  // finalize pays the payload's fee in ZNN.
  private async publishCall(data: Uint8Array, attached?: Attached): Promise<Hash> {
    const { domainId } = this.options.zenon
    const { plasmaLimit, key } = this.caller
    const api = this.zenon.embedded.settlement
    if (data.length <= settlement.MaxCallPayload) {
      return await this.publish(api.callL2(domainId, this.contractId, plasmaLimit, data, attached?.token, attached?.amount))
    }
    if (attached !== undefined) throw new Error("A payload in chunks carries no deposit")
    const prices = await api.getPeripheryConfig()
    if (prices === null) throw new Error("Settlement names no price for a payload in chunks")
    const plan = settlement.planChunkedInput(data, { znnPerByteOfPayload: prices.znnPerByteOfPayload }, 0)
    const start = api.chunkedInputStart(domainId, this.contractId, plasmaLimit, plan.payloadHash, plan.totalSize, plan.chunkCount)
    const chunks = plan.chunks.map(({ index, chunkHash, data: part }) =>
      api.chunkedInputChunk(domainId, plan.payloadHash, index, chunkHash, part))
    const record = await api.getChunkedInputRecord(domainId, key.address, plan.payloadHash)
    const live = record !== null && !record.isExpired
    const held = live ? await this.held(start, chunks) : new Set()
    if (!live) await this.publish(start)
    for (const chunk of chunks) if (!held.has(chunk)) await this.publish(chunk)
    return await this.publish(api.chunkedInputFinalize(domainId, plan.payloadHash, plan.fee))
  }

  // The chunks that Settlement has taken since it took the start. It says only
  // how many there are, and a pause can keep one out and let the next ones in.
  // So the account's own blocks have to tell.
  private async held(start: AccountBlockTemplate, chunks: AccountBlockTemplate[]): Promise<Set<AccountBlockTemplate>> {
    await this.caller.publisher.finish()
    const found = new Set<AccountBlockTemplate>()
    for await (const block of this.blocks()) {
      if (block.toAddress.toString() !== SETTLEMENT_ADDRESS.toString()) continue
      const same = [start, ...chunks].find(({ data }) => data.equals(block.data))
      if (same === undefined || !await this.took(block.hash)) continue
      if (same === start) break
      found.add(same)
    }
    return found
  }

  // The template of a call that carries `data` in one send.
  template(data: Uint8Array): AccountBlockTemplate {
    const { domainId } = this.options.zenon
    const { plasmaLimit } = this.caller
    return this.zenon.embedded.settlement.callL2(domainId, this.contractId, plasmaLimit, data)
  }

  // Sends a call of the vault, requires Settlement to accept it, and returns
  // its record once an executor has included it. `evidence` is the length of
  // the argument that proves something. A call that the vault reverted throws
  // after `log` has its record, since it still spent its gas. What such a call
  // handed over comes back through the domain's outbox.
  async call(
    method: string, args: Args, evidence: number, log: (record: CallRecord) => void, attached?: Attached,
  ): Promise<CallRecord> {
    return await (await this.send(method, args, evidence, log, attached)).record
  }

  // The same for a caller who goes on once Settlement has accepted the call, and
  // has to take care of what its record rejects with.
  async send(
    method: string, args: Args, evidence: number, log: (record: CallRecord) => void, attached?: Attached,
  ): Promise<{ record: Promise<CallRecord> }> {
    const { iface } = this.options
    const data = interfaceEncoderFor(iface.encoding).encodeCall(iface, method, args)
    const hash = await this.deliver(data, attached)
    return { record: this.record(method, evidence, data.length, hash, log) }
  }

  // Hands `data` to the contract as an input, requires Settlement to accept it,
  // and returns the send's hash.
  async deliver(data: Uint8Array, attached?: Attached): Promise<Hash> {
    return await this.accepted(await this.publishCall(data, attached))
  }

  // The account's newest send that handed this payload over in chunks, if one did
  // and Settlement took it. Settlement forgets the chunks
  // with that, so without this look a program that is started again would hand
  // all of them over once more. A longer chain can turn a refusal of the last
  // Momentums into a yes, so only a deep one counts.
  async handedOver(payload: Uint8Array): Promise<Hash | undefined> {
    const { settlement: api } = this.zenon.embedded
    await this.caller.publisher.finish()
    const { payloadHash, fee } = settlement.planChunkedInput(payload, { znnPerByteOfPayload: 1n }, 0)
    const { data } = api.chunkedInputFinalize(this.options.zenon.domainId, payloadHash, fee)
    let last: Hash | undefined
    for await (const block of this.blocks()) {
      last ??= block.hash
      const same = block.toAddress.toString() === SETTLEMENT_ADDRESS.toString() && data.equals(block.data)
      if (same && await this.took(block.hash, STAYS)) return block.hash
    }
    this.last = last ?? EMPTY_HASH
    return undefined
  }

  // The hash of a send to Settlement, once Settlement has accepted it and that lies so many Momentums deep.
  async accepted(hash: Hash, deep = 1): Promise<Hash> {
    if (!await this.took(hash, deep)) throw new Error(`Settlement rejected ${hash}`)
    return hash
  }

  // Whether Settlement has accepted a send that a Momentum holds, once it has
  // received it. A longer chain can take the Momentum of either away. Then the
  // send may have gone for good, and Settlement receives it with another block.
  private async took(hash: Hash, deep = 1): Promise<boolean> {
    const { ledger } = this.zenon
    const confirmed = await awaited(`Settlement to receive ${hash}`, async () => {
      const send = await ledger.getAccountBlockByHash(hash)
      if (!send) throw new Error("The chain no longer holds it")
      const receive = send.pairedAccountBlock && await ledger.getAccountBlockByHash(send.pairedAccountBlock.hash)
      return receive && (receive.confirmationDetail?.numConfirmations ?? 0) >= deep ? receive : undefined
    }, { silentMs: SILENT_MS })
    // Settlement writes 1 as the receive block's data when it accepts a call.
    const answer = Buffer.from(confirmed.data)
    return answer.length === 8 && answer.readBigUInt64BE() === 1n
  }

  private async record(
    method: string, evidence: number, payload: number, hash: Hash, log: (record: CallRecord) => void,
  ): Promise<CallRecord> {
    const { contract } = this.options
    const { key } = this.caller
    const receipt = await this.receipt(hash)
    if (receipt.receipt.contractId !== contract) throw new Error(`The receipt of ${hash} is another contract's`)
    const record: CallRecord = {
      method, caller: key.address.toString(), evidenceBytes: evidence, payloadBytes: payload,
      status: receipt.receipt.status, abortCode: receipt.receipt.abortCode, returnData: receipt.returnData,
      gasUsed: Number(receipt.receipt.gasUsed), globalInputIndex: Number(receipt.globalInputIndex),
      batchId: Number(receipt.batchId), sendHash: hash.toString(),
    }
    log(record)
    if (record.status !== "SUCCESS") throw new RevertedCall(method, record.status, record.abortCode, record.gasUsed)
    return record
  }

  // The own executor's receipt counts as soon as it has run the call.
  // Otherwise the client checks the receipt against the batch that Settlement
  // holds, and says so once it holds one.
  async receipt(hash: Hash): Promise<ReceiptResult> {
    return await awaited(`the receipt of ${hash}`, async (): Promise<ReceiptResult | undefined> => {
      const own = this.beside
        ? await this.source("pending").then(({ gateway }) => gateway.getReceipt(hash.toString())).catch(() => undefined)
        : undefined
      if (own !== undefined) return own.unverified
      try {
        const { gateway } = await this.source("latest")
        const { unverified: answer } = await gateway.getReceipt(hash.toString())
        return answer.tag !== "pending" && await gateway.verifyReceipt(hash.toString(), answer) ? answer : undefined
      } catch (error) {
        // Beside an own executor the program can do without the domain's
        // gateway.
        if (this.beside || passes(error)) return undefined
        throw error
      }
    })
  }
}
