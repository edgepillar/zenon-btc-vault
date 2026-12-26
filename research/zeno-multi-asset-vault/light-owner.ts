// What the programs of a deposit's owner in the vault that holds a Bitcoin light client share. light-deposit.ts hands a
// deposit over, and light-refund.ts gets it back. Like spv-deposit.ts and spv-refund.ts they keep no state: each round
// reads the client's head and the vault's record from the proven state, and `vault_evidence.light_owner` decides the
// next step from them and the owner's Bitcoin node. A decision may ask for more values of the same batch, as the
// relayer's does. spv-owner.ts takes the steps.
import { createHash } from "node:crypto"
import { chainId } from "zeno-client"
import { LIGHT_PLASMA_LIMIT, python } from "./light-relayer-service.js"
import {
  checkCommon, checkNode, ConfigError, isInteger, retried, type KeyConfig, type NodeConfig, type Snapshot, type VaultClient,
  type ZenonConfig,
} from "./spv-client.js"
import { waiter, type OwnerIO, type OwnerStep } from "./spv-owner.js"

export interface LightOwnerConfig {
  zenon: ZenonConfig
  // rules are those of the contract's module that shape the owner's calls, the regtest fixture's by default: how many
  // final blocks share a kept hash, how deep and for how long a block has to have been, and for a deposit how many blocks
  // after its funding the owner alone can take the bitcoin back, for how many blocks to come the vault has to have room, and
  // the fee that it takes, in the asset's smallest unit.
  vault: { contract: string; interface: string; rules?: LightRules }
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
  // and no deposit goes out.
  quiet?: number
}

export interface LightRules {
  kept: number
  settled: { depth: number; delay: number }
  csvDelay?: number
  room?: number
  fee?: number
}

export interface LightStep extends OwnerStep {
  step: "pay" | "register" | "wait" | "registered" | "authorize" | "authorized" | "refused" | "coinbase" | "refund" | "refunded" | "unknown"
  // For `coinbase`: the byte at which its piece, the evidence, starts.
  at: number | null
}

// The client's head and the vault's record at one batch, in hex.
export interface LightState {
  vault: { momentum: string; head: string | null }
  deposit: { record: string | null }
}

export const HEAD_KEY = Buffer.from("head").toString("hex")

// The key of the vault's record for an output, from its txid as Bitcoin Core shows it.
export function recordKey(txid: string, vout = 0): string {
  const place = Buffer.alloc(4)
  place.writeUInt32BE(vout)
  return createHash("sha3-256").update("vault").update(Buffer.from(txid, "hex").reverse()).update(place).digest("hex")
}

// Checks what both configurations have.
export function checkLightOwner(config: LightOwnerConfig, fail: (message: string) => never): void {
  checkCommon(config, fail)
  checkNode(config.bitcoin, fail)
  const { rules } = config.vault
  if (rules !== undefined && !(isInteger(rules.kept, 1) && isInteger(rules.settled?.depth, 1) && isInteger(rules.settled?.delay, 1))) {
    fail("needs how many blocks share a kept hash, and the depth and the delay that a block has to have been")
  }
  if (!isInteger(config.intervalMs, 1)) fail("needs an interval")
  if (!/^[1-9][0-9]*$/.test(config.plasmaLimit) || BigInt(config.plasmaLimit) < LIGHT_PLASMA_LIMIT) {
    fail(`needs a plasma limit of at least ${LIGHT_PLASMA_LIMIT}, which every call of the vault fits`)
  }
  if (config.from !== undefined && !isInteger(config.from, 0)) fail("needs the height from which to look as a whole number")
  if (config.quiet !== undefined && !isInteger(config.quiet, 1)) fail("needs a number of Momentums without an input")
}

// The chain ID of the domain's network. The module has to be the one that the caller has reviewed, and nobody may be able
// to change it.
export async function checkModule(client: VaultClient, network: string, contract: string, codeHash: string): Promise<string> {
  const chain = chainId(network).toString()
  if (await client.chain() !== chain) throw new ConfigError(`The gateway's domain is not on the network ${network}`)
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

// The reads, the decisions and the waits of a program. `way` names the decision, `input` holds the deposit as the
// decision takes it, and `key` is the key of the vault's record, once the output is there.
export function lightIO(
  client: VaultClient, config: LightOwnerConfig, way: "deposit" | "refund", input: object, key: string | null,
): Pick<OwnerIO<LightState, LightStep>, "read" | "decide" | "wait"> {
  // The batch that the last round read, from which its decision reads more.
  let batch: Snapshot | undefined
  const { rules } = config.vault
  return {
    read: async () => {
      const state = await retried(async () => {
        // The own executor shows a call before Settlement holds its batch.
        batch = await client.snapshot(client.beside ? "pending" : "latest", `0x${HEAD_KEY}`)
        const head = await batch.leaf(`0x${HEAD_KEY}`)
        const record = key === null ? null : await batch.leaf(`0x${key}`)
        return { vault: { momentum: String(await client.momentum()), head }, deposit: { record } }
      })
      return { state, domain: (await client.domain()).domain }
    },
    decide: async (state) => {
      const values: Record<string, string | null> = { [HEAD_KEY]: state.vault.head }
      if (key !== null) values[key] = state.deposit.record
      const { bitcoin: { rpcPort, cookie }, repository } = config
      return await decided<LightStep>(values, async (known) => await python(repository, [
        "vault_evidence.light_owner", "--rpc-port", String(rpcPort), "--cookie", cookie, way,
      ], JSON.stringify({
        ...input, momentum: Number(state.vault.momentum), values: known, from: config.from ?? 0,
        ...(rules === undefined ? {} : { rules }), ...(config.quiet === undefined ? {} : { quiet: config.quiet }),
      })), async (missing) => await retried(async () => await (batch as Snapshot).leaf(`0x${missing}`)))
    },
    wait: waiter(client),
  }
}
