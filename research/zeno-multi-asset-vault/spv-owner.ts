// What the programs of a deposit's owner share: the loop that takes one step
// after another, and the parts of their configuration and of their start that
// are the same. spv-deposit.ts hands a deposit over to the SPV-checked vault,
// and spv-refund.ts gets it back.
//
// Neither keeps any state: the next step follows from the vault, so a program
// can be stopped at any time and started again. A configuration, key or
// interface that it cannot start with ends it with 78. It prints each step and
// call as one line of JSON after a marker.
import { realpathSync } from "node:fs"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { parseInterface } from "zeno-client"
import {
  checkCommon, checkNode, checkpointHeight, ConfigError, EXIT_CONFIG, isInteger, loadKey, message, POLL_MS, retried, run, VaultClient,
  type KeyConfig, type NodeConfig, type Snapshot, type ZenonConfig,
} from "./spv-client.js"
import { ONE_SEND_EVIDENCE, REGTEST, RevertedCall, type DomainView } from "./spv-relayer.js"

export interface OwnerConfig {
  zenon: ZenonConfig
  // parameters are the constants of the vault's module that shape the owner's
  // calls, the regtest fixture's by default. The first two are MAX_HEADERS and
  // CHECKPOINT_DEPTH.
  vault: {
    contract: string; interface: string; firstCheckpoint?: number
    parameters?: { maxHeaders: number; depth: number; confirmations: number }
  }
  // The key of the account that the deposit belongs to.
  key: KeyConfig
  // The checkout whose `vault_evidence` decides each step.
  repository: string
  bitcoin: NodeConfig
  intervalMs: number
  // The input gas budget of each call, as Settlement's CallL2 takes it.
  plasmaLimit: string
}

// The vault and the deposit as `vault_evidence` takes them, with numbers of 64
// bits as text.
export interface VaultState {
  checkpoint: number
  checkpointHash: string | null
  bestHash: string | null
  bestWork: string | null
  momentum: string
  firstCheckpoint: number
}

// What the loop compares between two rounds.
export interface Followed {
  vault: { momentum: string }
  deposit: object
}

export interface OwnerState extends Followed {
  vault: VaultState
}

// A step names the method that it calls. One without a method waits, or ends
// the program.
export interface OwnerStep {
  step: string
  reason: string
  method: string | null
  evidence: string | null
  wakeAt: string | null
}

export interface OwnerIO<State extends Followed, Step extends OwnerStep> {
  read(): Promise<{ state: State; domain?: DomainView }>
  decide(state: State): Promise<Step>
  // Whether the step's call carries a deposit.
  pays(step: Step): boolean
  // Why the state that `read` returned last may lack a call that the program
  // or a run before it has made already. A step from such a state could make
  // that call again.
  lacks?(): Promise<string | undefined>
  // Throws a RevertedCall for a call that the vault reverted.
  submit(step: Step): Promise<void>
  // Resolves once the Momentum reaches `at`, if there is one, or after `ms`.
  wait(ms: number, at?: bigint): Promise<void>
  log(step: { step: string; reason: string }): void
}

// The least plasma limit, each call's gas budget, that a program accepts for a
// vault that takes `maxHeaders` headers. A header costs about 52,000 gas, and
// a proof in a block with a long coinbase a few million besides.
export const leastPlasmaLimit = (maxHeaders: number) => 5_000_000n + 53_000n * BigInt(maxHeaders)

// Whether two reads show the same vault and deposit, whatever the Momentum.
const same = (a: Followed, b: Followed) =>
  JSON.stringify([{ ...a.vault, momentum: "" }, a.deposit]) === JSON.stringify([{ ...b.vault, momentum: "" }, b.deposit])

// Takes step after step until one ends the program, and returns that one. A
// failed round, such as one whose node did not answer, is logged and tried
// again. So is a call that the vault refused. Mostly another call came first
// and the next round finds it, or a claim ran out on the way, but it is not
// sent again as long as nothing has changed, since each try costs gas.
export async function follow<State extends Followed, Step extends OwnerStep>(
  io: OwnerIO<State, Step>, intervalMs: number,
): Promise<Step> {
  let refused: { state: State; method: string } | undefined
  let last = ""
  for (;;) {
    // Waits for an interval, or until the Momentum `at`. The same reason is
    // told once.
    const wait = async (step: "wait" | "failed", reason: string, at?: bigint) => {
      if (reason !== last) io.log({ step, reason })
      last = reason
      await io.wait(intervalMs, at)
    }
    try {
      const { state, domain } = await io.read()
      const step = await io.decide(state)
      if (step.method === null) {
        if (step.step !== "wait") {
          io.log(step)
          return step
        }
        await wait("wait", step.reason, step.wakeAt === null ? undefined : BigInt(step.wakeAt))
        continue
      }
      const { closed } = domain ?? {}
      const long = (step.evidence?.length ?? 0) / 2 > ONE_SEND_EVIDENCE
      if (closed !== undefined && (!closed.short || long || io.pays(step))) {
        await wait("wait", `Settlement does not take the call: ${closed.reason}`, closed.until)
        continue
      }
      if (refused !== undefined && refused.method === step.method && same(refused.state, state)) {
        await io.wait(intervalMs)
        continue
      }
      const lacking = await io.lacks?.()
      if (lacking !== undefined) {
        await wait("wait", lacking)
        continue
      }
      io.log(step)
      last = ""
      try {
        await io.submit(step)
        refused = undefined
      } catch (error) {
        if (error instanceof RevertedCall) refused = { state, method: step.method }
        throw error
      }
    } catch (error) {
      await wait("failed", message(error))
    }
  }
}

export const isHash = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}$/.test(value)

// Checks what both configurations have.
export function checkOwner(config: OwnerConfig, fail: (message: string) => never): void {
  checkCommon(config, fail)
  checkNode(config.bitcoin, fail)
  const { parameters } = config.vault
  if (parameters !== undefined) {
    const { maxHeaders, depth, confirmations } = parameters
    if (![maxHeaders, depth, confirmations].every((value) => isInteger(value, 1)) || confirmations > depth || depth >= maxHeaders) {
      fail("needs the vault's parameters, with confirmations within depth and depth below maxHeaders")
    }
  }
  if (!isInteger(config.intervalMs, 1)) fail("needs an interval")
  const maxHeaders = parameters?.maxHeaders ?? REGTEST.maxHeaders
  if (!/^[1-9][0-9]*$/.test(config.plasmaLimit) || BigInt(config.plasmaLimit) < leastPlasmaLimit(maxHeaders)) {
    fail(`needs a plasma limit of at least ${leastPlasmaLimit(maxHeaders)}, which a call over ${maxHeaders} headers can need`)
  }
}

// A txid or block hash between Bitcoin Core's byte order and the contract's.
export const reversed = (display: string) => Buffer.from(display, "hex").reverse()

// A stored number, as text.
export const number = (value: string | null) => value === null ? null : BigInt(`0x${value}`).toString()

// What `open` needs of a configuration.
export interface Openable {
  zenon: ZenonConfig
  vault: { contract: string; interface: string }
  key: KeyConfig
  plasmaLimit: string
}

// What a program starts with. Any failure here is a ConfigError.
async function start<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read()
  } catch (error) {
    throw error instanceof ConfigError ? error : new ConfigError(message(error))
  }
}

// Reads the configuration and the vault's interface.
export async function prepare<Config extends Pick<Openable, "vault">>(path: string, parse: (text: string) => Config) {
  return await start(async () => {
    const config = parse(await readFile(path, "utf8"))
    return { config, iface: parseInterface(JSON.parse(await readFile(config.vault.interface, "utf8"))) }
  })
}

// The same with the key, and connects.
export async function open<Config extends Openable>(path: string, parse: (text: string) => Config) {
  const { config, iface } = await prepare(path, parse)
  const key = await start(async () => await loadKey(config.key))
  const client = await VaultClient.connect({
    zenon: config.zenon, contract: config.vault.contract, iface, key, plasmaLimit: BigInt(config.plasmaLimit),
  })
  return { config, key, client }
}

// What `vault_evidence`'s module answers about the state, from the owner's
// Bitcoin node.
export async function ask<Answer>(config: OwnerConfig, module: string, state: object): Promise<Answer> {
  const { bitcoin: { rpcPort, cookie }, vault: { parameters } } = config
  const { stdout } = await run("python3", [
    "-B", "-m", `vault_evidence.${module}`, "--rpc-port", String(rpcPort), "--cookie", cookie,
    JSON.stringify({ ...state, ...(parameters === undefined ? {} : { parameters }) }),
  ], { cwd: config.repository, timeout: 10 * 60 * 1000, maxBuffer: 1024 * 1024 })
  return JSON.parse(stdout) as Answer
}

// The reads and waits of a program. `read` adds its own part to the vault's
// state at one batch.
export function reads<State extends OwnerState>(
  client: VaultClient, config: OwnerConfig, read: (snapshot: Snapshot, vault: VaultState) => Promise<State>,
): Pick<OwnerIO<State, OwnerStep>, "read" | "wait"> {
  const { firstCheckpoint = 0 } = config.vault
  return {
    read: async () => ({
      state: await retried(async () => {
        const snapshot = await client.snapshot(client.beside ? "pending" : "latest", "checkpoint_fields")
        const { leaf } = snapshot
        return await read(snapshot, {
          checkpoint: checkpointHeight(await leaf("checkpoint_fields"), firstCheckpoint), checkpointHash: await leaf("checkpoint_hash"),
          bestHash: await leaf("best_hash"), bestWork: await leaf("best_work"), momentum: String(await client.momentum()),
          firstCheckpoint,
        })
      }),
      domain: (await client.domain()).domain,
    }),
    wait: waiter(client),
  }
}

// Resolves once the Momentum reaches `at`, if there is one, or after `ms`.
export function waiter(client: VaultClient): (ms: number, at?: bigint) => Promise<void> {
  return async (ms, at) => {
    const deadline = Date.now() + ms
    while (Date.now() < deadline && (at === undefined || await client.momentum() < at)) {
      await new Promise((resolve) => setTimeout(resolve, Math.min(POLL_MS, Math.max(deadline - Date.now(), 0))))
    }
  }
}

// Runs a program if it was started as one, and not imported. It ends with 0
// unless `main` throws.
export function runProgram(url: string, marker: string, main: (configPath: string) => Promise<void>): void {
  const invoked = process.argv[1]
  if (invoked === undefined || realpathSync(invoked) !== realpathSync(fileURLToPath(url))) return
  main(process.argv[2] ?? "").then(
    () => process.exit(0),
    (error) => {
      console.log(`${marker}_FAILED`, message(error))
      process.exit(error instanceof ConfigError ? EXIT_CONFIG : 1)
    },
  )
}
