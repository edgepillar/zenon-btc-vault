// What the programs of a deposit's owner in the vault that holds a Bitcoin light client share. light-deposit.ts hands a
// deposit over, and light-refund.ts gets it back. Like spv-deposit.ts and spv-refund.ts they keep no state: each round
// reads the client's head and the vault's record from the proven state, and `vault_evidence.light_owner` decides the
// next step from them and the owner's Bitcoin node. A decision may ask for more values of the same batch, as the
// relayer's does. spv-owner.ts takes the steps. The programs end once the record says that all is done and a longer chain
// of Zenon's cannot take that away any more.
import { createHash } from "node:crypto"
import { chainId } from "zeno-client"
import { QSR_ZTS, ZNN_ZTS } from "znn-typescript-sdk"
import { LIGHT_PLASMA_LIMIT, python, SEARCH_TIMEOUT_MS } from "./light-relayer-service.js"
import type { ModuleRules } from "./light-rules.js"
import {
  checkCommon, checkNode, ConfigError, isInteger, isText, retried, STAYS, type KeyConfig, type NodeConfig,
  type Snapshot, type VaultClient, type ZenonConfig,
} from "./spv-client.js"
import { waiter, type OwnerIO, type OwnerStep } from "./spv-owner.js"
import { newest } from "./spv-relayer-service.js"

// The coins that the vault takes.
export const TOKENS = { ZNN: ZNN_ZTS, QSR: QSR_ZTS }

export interface LightOwnerConfig {
  zenon: ZenonConfig
  // The rules are the file that the module's build writes.
  vault: { contract: string; interface: string; rules: string }
  // The key of the account that the deposit belongs to.
  key: KeyConfig
  // The checkout whose `vault_evidence` decides each step.
  repository: string
  bitcoin: NodeConfig
  intervalMs: number
  // The input gas budget of each call, as Settlement's CallL2 takes it.
  plasmaLimit: string
  // The height from which the node looks for the owner's transactions.
  from?: number
  // After how many Momentums without an input nobody seems to keep the client running, 720 by default. Then no bitcoin
  // and no deposit goes out, and a refund that waits says so.
  quiet?: number
}

export interface LightStep extends OwnerStep {
  step: "pay" | "register" | "wait" | "registered" | "authorize" | "authorized" | "refused" | "coinbase" | "refund" | "refunded" | "unknown"
  // For `coinbase`: the byte at which its piece, the evidence, starts.
  at: number | null
}

// The client's head and the vault's record at one batch, in hex. For a deposit also how many bytes of storage quota the vault
// has left, where its domain keeps one.
export interface LightState {
  vault: { momentum: string; head: string | null; spare?: number }
  deposit: { record: string | null }
}

export const HEAD_KEY = Buffer.from("head").toString("hex")

// The key of the vault's record for an output, from its txid as Bitcoin Core shows it.
export function recordKey(txid: string, vout = 0): string {
  const place = Buffer.alloc(4)
  place.writeUInt32BE(vout)
  return createHash("sha3-256").update("vault").update(Buffer.from(txid, "hex").reverse()).update(place).digest("hex")
}

// The bytes of the vault's record that hold the index of the input that wrote it last, as `Vault.read` in light_owner.py reads
// them.
const WRITER = [111, 119] as const

// The index of the input that has written a record last.
export function writer(record: string): bigint {
  const [from, to] = WRITER
  const bytes = Buffer.from(record, "hex")
  if (bytes.length < to) throw new Error("Expected a vault's record")
  return bytes.subarray(from, to).readBigUInt64BE()
}

// With these the program ends, since the vault's record says that all is done.
const LAST: LightStep["step"][] = ["registered", "authorized", "refunded"]

// What is left of a decision. A longer chain can take away the call that wrote the record, and after its end the program could not
// make it again. So it ends only once that call lies deep enough.
export async function lasting(step: LightStep, batch: Pick<Snapshot, "lies">, record: string | null): Promise<LightStep> {
  if (!LAST.includes(step.step) || record === null || await batch.lies(writer(record), STAYS)) return step
  return { ...step, step: "wait", reason: `${step.reason}. A longer chain could still take that away`, wakeAt: null }
}

// Checks what both configurations have.
export function checkLightOwner(config: LightOwnerConfig, fail: (message: string) => never): void {
  checkCommon(config, fail)
  checkNode(config.bitcoin, fail)
  if (!isText(config.vault.rules)) fail("needs the file with the module's rules")
  if (!isInteger(config.intervalMs, 1)) fail("needs an interval")
  if (!/^[1-9][0-9]*$/.test(config.plasmaLimit) || BigInt(config.plasmaLimit) < LIGHT_PLASMA_LIMIT) {
    fail(`needs a plasma limit of at least ${LIGHT_PLASMA_LIMIT}, which every call of the vault fits`)
  }
  if (config.from !== undefined && !isInteger(config.from, 0)) fail("needs the height from which to look as a whole number")
  if (config.quiet !== undefined && !isInteger(config.quiet, 1)) fail("needs a number of Momentums without an input")
}

// The chain ID of the domain's network, which the gateway has to name too.
export async function checkNetwork(client: Pick<VaultClient, "chain">, network: string): Promise<string> {
  const chain = chainId(network).toString()
  if (await client.chain() !== chain) throw new ConfigError(`The gateway's domain is not on the network ${network}`)
  return chain
}

// The same. The module has to be the one that the caller has reviewed, and nobody may be able to change it.
export async function checkModule(client: VaultClient, network: string, contract: string, codeHash: string): Promise<string> {
  const chain = await checkNetwork(client, network)
  const module = await client.module()
  if (module.codeHash !== codeHash || !module.immutable) {
    throw new ConfigError(`The contract ${contract} has another module, or one that its owner can change`)
  }
  return chain
}

// Asks a decision until it has every value that it needs, which `read` fetches by key.
export async function decided<Answer>(
  values: Record<string, string | null>, ask: (values: Record<string, string | null>) => Promise<Answer | { missing: string }>,
  read: (key: string) => Promise<string | null>,
): Promise<Answer> {
  for (;;) {
    const answer = await ask(values)
    if (typeof answer !== "object" || answer === null || !("missing" in answer)) return answer as Answer
    if (answer.missing in values) throw new Error(`The decision asks for ${answer.missing} again`)
    values[answer.missing] = await read(answer.missing)
  }
}

// What an account has sent to Settlement, whether that has received it for good, and how many inputs it has received by now.
export interface Account {
  newest(): Promise<{ hash: string; received: boolean } | undefined>
  received(): Promise<bigint>
}

// Tells whether a state may lack a call that the account has made already: one of a run before, or one whose receipt did not
// come because the gateway or the executor was down. Without that call the program would make it again, and hand over a
// deposit twice. Settlement takes an account's blocks in their order, so the newest call is enough to look for. It has to lie
// some Momentums deep, since a longer chain can change its place among the inputs. The next call goes right after the account's
// last block as it was at this look, so an earlier version of it that some node still has cannot count beside it.
export class OwnCalls {
  private readonly account: Account
  // How many of the domain's inputs a state has to hold for this call to be among them.
  private held?: { hash: string; inputs: bigint }

  constructor(account: Account) {
    this.account = account
  }

  // `inputs` says how many of the domain's inputs led to the state.
  async lacking(inputs: () => Promise<bigint>): Promise<string | undefined> {
    const newest = await this.account.newest()
    if (newest === undefined) return undefined
    if (!newest.received) return `Settlement has not received the account's last call ${newest.hash} yet, or only just now`
    const lacks = `The vault's state may lack the account's last call ${newest.hash}`
    // The call is one of those that Settlement has received by now. The state may have been read before that, on a chain with more
    // inputs that has gone meanwhile. So only a later one counts.
    if (this.held?.hash !== newest.hash) {
      this.held = { hash: newest.hash, inputs: await this.account.received() }
      return lacks
    }
    return await inputs() < this.held.inputs ? lacks : undefined
  }
}

// The batch that a round decides from. An executor beside the program shows a call before Settlement holds its batch. While
// that one is down or behind, Settlement's newest batch has to do, and while the domain's gateway is down, the executor's.
export async function newestBatch(client: Pick<VaultClient, "beside" | "snapshot">): Promise<Snapshot> {
  const open = async (tag: "latest" | "pending") => await client.snapshot(tag, `0x${HEAD_KEY}`)
  if (!client.beside) return await open("latest")
  const read = async (tag: "latest" | "pending") => await retried(async () => {
    const batch = await open(tag)
    return { batch, inputs: await batch.inputs() }
  })
  const [own, settled] = await Promise.allSettled([read("pending"), read("latest")])
  return newest(own, settled).state.batch
}

// The reads, the decisions and the waits of a program, and its own calls, which have to hear of each new one. `way` names
// the decision, `input` holds the deposit as the decision takes it, and `key` is the key of the vault's record, once the
// output is there.
export function lightIO(
  client: VaultClient, config: LightOwnerConfig, rules: ModuleRules, way: "deposit" | "refund", input: object, key: string | null,
): Pick<OwnerIO<LightState, LightStep>, "read" | "decide" | "lacks" | "wait"> {
  // The batch that the last round read, from which its decision reads more.
  let batch: Snapshot | undefined
  const own = new OwnCalls({ newest: () => client.newest(), received: async () => (await client.domain()).received })
  return {
    lacks: async () => await own.lacking(() => retried(() => (batch as Snapshot).inputs())),
    read: async () => {
      const state = await retried(async () => {
        batch = await newestBatch(client)
        const head = await batch.leaf(`0x${HEAD_KEY}`)
        const record = key === null ? null : await batch.leaf(`0x${key}`)
        const quota = way === "deposit" ? await batch.quota() : undefined
        const spare = quota === undefined ? {} : { spare: quota.purchased - quota.used }
        return { vault: { momentum: String(await client.momentum()), head, ...spare }, deposit: { record } }
      })
      return { state, domain: (await client.domain()).domain }
    },
    decide: async (state) => {
      const values: Record<string, string | null> = { [HEAD_KEY]: state.vault.head }
      if (key !== null) values[key] = state.deposit.record
      const { bitcoin: { rpcPort, cookie }, repository } = config
      const step = await decided<LightStep>(values, async (known) => await python(repository, [
        "vault_evidence.light_owner", "--rpc-port", String(rpcPort), "--cookie", cookie, way,
      ], JSON.stringify({
        ...input, momentum: Number(state.vault.momentum), values: known, from: config.from ?? 0,
        ...(state.vault.spare === undefined ? {} : { spare: state.vault.spare }),
        rules: {
          kept: rules.client.kept, settled: way === "deposit" ? rules.funding : rules.refund, csvDelay: rules.csvDelay, room: rules.room,
        },
        ...(config.quiet === undefined ? {} : { quiet: config.quiet }),
      }), SEARCH_TIMEOUT_MS), async (missing) => await retried(async () => await (batch as Snapshot).leaf(`0x${missing}`)))
      return await retried(async () => await lasting(step, batch as Snapshot, state.deposit.record))
    },
    wait: waiter(client),
  }
}
